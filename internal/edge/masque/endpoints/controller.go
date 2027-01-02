package endpoints

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/masque/wake"
)

const FenceLabel = "masque.galactic.datumapis.com/endpoint-fence"

// FenceAnnotation is set on a MASQUEEndpoint by the fence's writer to the
// revision the endpoint's fence accepts. The provider cannot watch fences, so
// this change of the endpoint is what tells it to read the fence again.
const FenceAnnotation = "masque.galactic.datumapis.com/fence-revision"

const stateApplied = "Applied"
const stateDisabled = "Disabled"
const stateError = "Error"

type Fence struct {
	Name            string                              `json:"name"`
	ObjectUID       string                              `json:"objectUID"`
	RevokedRevision int64                               `json:"revokedRevision,omitempty"`
	Spec            galacticv1alpha1.MASQUEEndpointSpec `json:"spec"`
	Removed         bool                                `json:"removed"`
}

type Controller struct {
	syncOnce                    sync.Once
	syncGate                    chan struct{}
	transportEpoch              atomic.Uint64
	prepared                    atomic.Pointer[preparation]
	Ready                       func() bool
	Client                      client.Client
	Registry                    *Registry
	Namespace, Provider, PodUID string
	// CertificateNamespace is the namespace the endpoints' certificate
	// Secrets are read from. Empty means Namespace, the endpoints' own.
	CertificateNamespace string
	// Changed, when set, runs after every pass and whenever the registry
	// drops an entry or a watch changes state, so that what publishes the
	// controller's Prepared state can look at it again.
	Changed func()
	// Retry is the wait before a failed pass is retried. Zero means
	// wake.DefaultBackoff.
	Retry wake.Backoff
	// ListenerAttachment, when set, names the pod's attachment to the public
	// listener's EdgeService, empty until known. The readiness consumers
	// reject an acknowledgment that does not follow the attachment's
	// creation, so one is written again when it does not.
	ListenerAttachment func() string

	// wakeup runs a pass; Run waits on it and Poke fires it.
	wakeOnce sync.Once
	wakeup   *wake.Trigger
	// secrets watches the Secrets the endpoints reference, one watch each.
	// watcher and runCtx are Run's, for starting them.
	secrets secretWatches
	watcher client.WithWatch
	runCtx  context.Context

	// passAt and passGen are when and in which run of the watches the
	// current pass began. Sync holds syncGate while it sets and reads them.
	passAt  time.Time
	passGen uint64
}

type endpointVersion struct {
	uid      types.UID
	spec     galacticv1alpha1.MASQUEEndpointSpec
	deleting bool
}

type preparation struct {
	epoch uint64
	// checked is when the pass that made the preparation began, and gen the
	// run of the watches it began in.
	checked   time.Time
	gen       uint64
	endpoints map[string]endpointVersion
}

// fresh reports whether p is still vouched for: without watches, it is
// younger than MaxStaleness; with them, every watch is established and
// unchanged since the pass, and no change they reported has waited
// MaxStaleness for a pass.
func (controller *Controller) fresh(p *preparation) bool {
	registry := controller.Registry
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if registry.watches == nil {
		return time.Since(p.checked) < MaxStaleness
	}
	return registry.confirmed(p.checked, p.gen)
}

func (controller *Controller) changed() {
	if controller.Changed != nil {
		controller.Changed()
	}
}

func SameIdentity(first, second galacticv1alpha1.MASQUEEndpointSpec) bool {
	return first.Hostname == second.Hostname && first.Provider == second.Provider
}

// RefusalError is an error that says an endpoint may not be granted on, as
// decided from what the API returned, unlike an error that says the
// endpoint could not be read.
type RefusalError string

func (r RefusalError) Error() string { return string(r) }

func GrantRevision(ctx context.Context, reader client.Reader, namespace, hostname string) (int64, int64, error) {
	var config corev1.ConfigMap
	if err := reader.Get(ctx, client.ObjectKey{Namespace: namespace, Name: FenceName(hostname)}, &config); err != nil {
		return 0, 0, err
	}
	var fence Fence
	if err := json.Unmarshal([]byte(config.Data["fence.json"]), &fence); err != nil {
		return 0, 0, fmt.Errorf("%w: %w", RefusalError("endpoint fence does not decode"), err)
	}
	if fence.Removed || !fence.Spec.Enabled {
		return 0, 0, RefusalError("endpoint is revoked")
	}
	return fence.Spec.Revision, fence.RevokedRevision, nil
}

func (controller *Controller) Sync(ctx context.Context) error {
	controller.syncOnce.Do(func() { controller.syncGate = make(chan struct{}, 1) })
	select {
	case controller.syncGate <- struct{}{}:
		defer func() { <-controller.syncGate }()
	case <-ctx.Done():
		return ctx.Err()
	}
	defer controller.changed()
	controller.passAt, controller.passGen = controller.Registry.now(), controller.Registry.Gen()
	previous := controller.prepared.Load()
	prepared := &preparation{epoch: controller.transportEpoch.Load(), gen: controller.passGen,
		endpoints: map[string]endpointVersion{}}
	ready := controller.Ready == nil || controller.Ready()
	completed := false
	defer func() {
		if !completed {
			controller.prepared.Store(nil)
		}
	}()
	var endpoints galacticv1alpha1.MASQUEEndpointList
	if err := controller.Client.List(ctx, &endpoints, client.InNamespace(controller.Namespace)); err != nil {
		completed = controller.keeps(ctx, previous, prepared.epoch, nil, ready, []error{err})
		return err
	}
	seen := map[string]bool{}
	hostnames := map[string]int{}
	secrets := map[string]bool{}

	// The pass records every listed endpoint before touching any of them, so
	// a pass abandoned part way still compares the whole listed set with the
	// previous preparation.
	for _, endpoint := range endpoints.Items {
		hostnames[endpoint.Spec.Hostname]++
		if endpoint.Spec.Provider == controller.Provider {
			seen[endpoint.Spec.Hostname] = true
			if endpoint.Spec.Enabled && endpoint.DeletionTimestamp.IsZero() && endpoint.Spec.CertificateRef.Name != "" {
				secrets[endpoint.Spec.CertificateRef.Name] = true
			}
			prepared.endpoints[endpoint.Name] = endpointVersion{uid: endpoint.UID, spec: endpoint.Spec,
				deleting: !endpoint.DeletionTimestamp.IsZero()}
		}
	}
	var failures []error
	// stopped is set once the pass's context has ended or an API call timed
	// out, was throttled or was cancelled. None of these says anything about
	// the endpoints not yet reached, so the pass neither removes nor
	// acknowledges them: their registry entries keep the state of their last
	// successful check and expire MaxStaleness after it, like the entries of a
	// pass whose List failed. Disabled and deleting endpoints still leave the
	// registry, which is the safe direction and needs no API call.
	stopped := false
	for _, endpoint := range endpoints.Items {
		spec := endpoint.Spec
		if spec.Provider != controller.Provider {
			continue
		}
		if !stopped {
			if err := ctx.Err(); err != nil {
				failures, stopped = append(failures, err), true
			}
		}
		if !stopped {
			applyErr, reportErr, stop := controller.syncEndpoint(ctx, &endpoint, hostnames[spec.Hostname] > 1)
			if !stop {
				if reportErr != nil {
					failures = append(failures, reportErr)
				}
				if applyErr != nil && controller.unserved(previous, prepared, &endpoint) {
					// Nothing of this endpoint is installed, so no request
					// reaches it. Leaving it out of the preparation keeps the
					// listener Ready for the endpoints already served, and the
					// next pass that applies it records it.
					delete(prepared.endpoints, endpoint.Name)
					continue
				}
				ready = ready && applyErr == nil
				continue
			}
			failures, stopped = append(failures, applyErr), true
		}
		if !spec.Enabled || !endpoint.DeletionTimestamp.IsZero() {
			controller.Registry.Remove(spec.Hostname)
		}
	}
	controller.Registry.removeAbsent(seen)
	// A pass that stopped early has not seen every endpoint, so it may start
	// watches but not stop them.
	controller.followSecrets(secrets, !stopped)
	if ready && len(failures) == 0 && prepared.epoch == controller.transportEpoch.Load() &&
		(controller.Ready == nil || controller.Ready()) {
		prepared.checked = time.Now()
		if controller.Registry.watches != nil {
			prepared.checked = controller.passAt
		}
		controller.prepared.Store(prepared)
		completed = true
	} else if len(failures) > 0 {
		completed = controller.keeps(ctx, previous, prepared.epoch, prepared.endpoints, ready, failures)
	}
	return errors.Join(failures...)
}

// followSecrets starts the watch of each Secret the pass saw referenced, and,
// when the pass saw every endpoint, stops those no endpoint references. It
// does nothing before Run.
func (controller *Controller) followSecrets(names map[string]bool, complete bool) {
	if controller.runCtx == nil {
		return
	}
	// An endpoint whose new Secret cannot be read yet keeps serving from the
	// Secret its entry rests on, so that Secret stays watched until the
	// entry moves off it.
	for _, name := range controller.Registry.servedSecrets() {
		names[name] = true
	}
	controller.secrets.follow(controller.runCtx, controller.watcher, controller.certificateNamespace(), names, complete,
		func() {
			controller.Registry.Noted()
			controller.Poke()
		}, func() {
			controller.Registry.Wake()
			controller.changed()
		})
}

// unserved reports whether an endpoint that failed to apply is one the
// listener never served. What decides it is that the previous preparation of
// this transport epoch does not list the endpoint, so no earlier pass vouched
// for it. The registry check is a backstop: the validation, duplicate and
// fence paths already leave the hostname with no entry, so it only guards an
// entry that another endpoint installed for the same hostname.
func (controller *Controller) unserved(previous, prepared *preparation,
	endpoint *galacticv1alpha1.MASQUEEndpoint) bool {
	if previous == nil || previous.epoch != prepared.epoch {
		return false
	}
	if _, listed := previous.endpoints[endpoint.Name]; listed {
		return false
	}
	_, installed := controller.Registry.Current(endpoint.Spec.Hostname)
	return !installed
}

// syncEndpoint applies one listed endpoint and acknowledges it. It returns the
// endpoint's apply error and the acknowledgment's error. When a fence or
// certificate read fails without evidence about the endpoint, it returns that
// error with stop set and leaves the endpoint's registry entry and status as
// they were: activate either keeps the previous entry or replaces it whole.
func (controller *Controller) syncEndpoint(ctx context.Context, endpoint *galacticv1alpha1.MASQUEEndpoint,
	duplicate bool) (applyErr, reportErr error, stop bool) {
	spec := endpoint.Spec
	applyErr = ValidateSpec(spec)
	if duplicate {
		applyErr = errors.New("duplicate endpoint identity or hostname")
	}
	if applyErr == nil {
		if applyErr = acceptedFence(ctx, controller.Client, endpoint); abandoned(applyErr) {
			return applyErr, nil, true
		}
	}
	if applyErr != nil || !spec.Enabled || !endpoint.DeletionTimestamp.IsZero() {
		controller.Registry.Remove(spec.Hostname)
	} else if applyErr = controller.activate(ctx, endpoint); abandoned(applyErr) {
		return applyErr, nil, true
	}
	return applyErr, controller.report(ctx, endpoint, applyErr), false
}

// keeps reports whether a synchronization pass that failed should leave the
// previous preparation in place. It does when the pass failed only on API
// timeouts or throttling, every endpoint it reached applied, the transport is
// ready and unchanged, and the endpoints it listed, if it listed any, are
// those the previous preparation recorded. The previous preparation then ages
// out through MaxStaleness instead of clearing readiness at once, and Prepared
// still requires each of its enabled endpoints to be applied and fresh. The
// pass's context counts as a failure once it ended, so a cancelled pass never
// keeps the previous preparation, whatever error its calls returned.
func (controller *Controller) keeps(ctx context.Context, previous *preparation, epoch uint64,
	observed map[string]endpointVersion, ready bool, failures []error) bool {
	if err := ctx.Err(); err != nil {
		failures = append(slices.Clip(failures), err)
	}
	if previous == nil || previous.epoch != epoch || epoch != controller.transportEpoch.Load() ||
		!ready || controller.Ready != nil && !controller.Ready() ||
		observed != nil && !maps.Equal(observed, previous.endpoints) {
		return false
	}
	for _, err := range failures {
		if !transient(err) {
			return false
		}
	}
	return true
}

func (controller *Controller) Invalidate() {
	controller.transportEpoch.Add(1)
	controller.prepared.Store(nil)
	// The preparation of the new epoch needs a pass of its own.
	controller.Poke()
}

// trigger returns the trigger Run waits on.
func (controller *Controller) trigger() *wake.Trigger {
	controller.wakeOnce.Do(func() { controller.wakeup = wake.NewTrigger() })
	return controller.wakeup
}

// Poke runs a pass. Call it when something a pass reads and no watch
// reports changes: the provider becoming Ready, the listener binding, the
// transport epoch.
func (controller *Controller) Poke() { controller.trigger().Fire() }

func (controller *Controller) Prepared() bool {
	prepared := controller.prepared.Load()
	if prepared == nil || prepared.epoch != controller.transportEpoch.Load() ||
		!controller.fresh(prepared) || controller.Ready != nil && !controller.Ready() {
		return false
	}
	for _, version := range prepared.endpoints {
		if version.spec.Enabled && !version.deleting && !controller.Registry.Applied(version.spec) {
			return false
		}
	}
	return controller.current(prepared) && prepared.epoch == controller.transportEpoch.Load()
}

// current reports whether prepared is still the latest preparation, or was
// replaced by a later synchronization of the same transport epoch. A routine
// Sync stores a new preparation every pass, and that must not fail a check
// that started against the previous one, even when the pass recorded an added
// or changed endpoint. A pass that failed clears the preparation instead, so
// a replacement that exists completed with every endpoint it listed applied.
func (controller *Controller) current(prepared *preparation) bool {
	latest := controller.prepared.Load()
	return latest == prepared || latest != nil && latest.epoch == prepared.epoch
}

// abandoned reports whether err ends a synchronization pass without evidence
// about the endpoint: the API call timed out, was throttled or was cancelled.
// An answer the API server did give, such as a missing or rejected fence,
// remains evidence even when the pass's context ended right after it.
func abandoned(err error) bool {
	return transient(err) || errors.Is(err, context.Canceled)
}

// transient reports whether err is a timeout or throttling of an API call,
// which says nothing about the endpoints themselves.
func transient(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || apierrors.IsTimeout(err) ||
		apierrors.IsServerTimeout(err) || apierrors.IsTooManyRequests(err) || apierrors.IsServiceUnavailable(err)
}

func (controller *Controller) Prepare(ctx context.Context) error {
	prepared := controller.prepared.Load()
	if prepared == nil || prepared.epoch != controller.transportEpoch.Load() ||
		!controller.fresh(prepared) || controller.Ready != nil && !controller.Ready() {
		return errors.New("endpoint synchronization for the current transport is pending")
	}
	var list galacticv1alpha1.MASQUEEndpointList
	if err := controller.Client.List(ctx, &list, client.InNamespace(controller.Namespace)); err != nil {
		return err
	}
	// The registry serves a hostname only while it holds a current certificate
	// for it, so an endpoint the last synchronization did not record has no
	// path and cannot be published by mistake. Adding one never withdraws the
	// listener for the rest. Every other change fails the check, as does a
	// removal, because the next synchronization is what revokes them.
	matched := 0
	for _, endpoint := range list.Items {
		if endpoint.Spec.Provider != controller.Provider {
			continue
		}
		previous, ok := prepared.endpoints[endpoint.Name]
		if !ok {
			continue
		}
		matched++
		version := endpointVersion{uid: endpoint.UID, spec: endpoint.Spec,
			deleting: !endpoint.DeletionTimestamp.IsZero()}
		if previous == version {
			if endpoint.Spec.Enabled && endpoint.DeletionTimestamp.IsZero() && !controller.Registry.Applied(endpoint.Spec) {
				return errors.New("endpoint certificate is not installed or is stale")
			}
			continue
		}
		// Only a change that keeps the same identity, hostname and
		// certificate reference of an enabled endpoint is tolerated, and only
		// while the old or the new version is installed, so a pass that lands
		// during this check does not fail it. Disabling, deleting, renaming
		// the hostname or rotating the certificate fail until the pass that
		// applies them completes.
		if previous.uid != version.uid || !previous.spec.Enabled || previous.deleting ||
			!endpoint.Spec.Enabled || version.deleting ||
			previous.spec.Hostname != endpoint.Spec.Hostname ||
			previous.spec.CertificateRef != endpoint.Spec.CertificateRef ||
			!controller.Registry.Applied(previous.spec) && !controller.Registry.Applied(endpoint.Spec) {
			return errors.New("endpoint registration changed since synchronization")
		}
	}
	if matched != len(prepared.endpoints) {
		return errors.New("endpoint registration changed since synchronization")
	}
	if !controller.current(prepared) || prepared.epoch != controller.transportEpoch.Load() ||
		controller.Ready != nil && !controller.Ready() {
		return errors.New("endpoint synchronization changed before listener publication")
	}
	return nil
}

// certificateNamespace is the namespace certificate Secrets are read from.
func (controller *Controller) certificateNamespace() string {
	if controller.CertificateNamespace != "" {
		return controller.CertificateNamespace
	}
	return controller.Namespace
}

func (controller *Controller) activate(ctx context.Context, endpoint *galacticv1alpha1.MASQUEEndpoint) error {
	spec := endpoint.Spec
	var secret corev1.Secret
	key := client.ObjectKey{Namespace: controller.certificateNamespace(), Name: spec.CertificateRef.Name}
	sgen := controller.secrets.SecretGen(key.Name)
	err := controller.Client.Get(ctx, key, &secret)
	if err == nil {
		err = controller.Registry.ApplyWith(endpoint, &secret, controller.passAt, controller.passGen, sgen)
	}
	if err == nil {
		return nil
	}
	current, ok := controller.Registry.Current(spec.Hostname)
	if !ok {
		return err
	}
	if current == spec || current.CertificateRef.Name == spec.CertificateRef.Name && apierrors.IsNotFound(err) {
		if apierrors.IsNotFound(err) {
			controller.Registry.Remove(spec.Hostname)
		}
		return err
	}
	key.Name = current.CertificateRef.Name
	var previous corev1.Secret
	if previousErr := controller.Client.Get(ctx, key, &previous); previousErr == nil {
		old := endpoint.DeepCopy()
		old.Spec = current
		_ = controller.Registry.ApplyWith(old, &previous, controller.passAt, controller.passGen,
			controller.secrets.SecretGen(key.Name))
	} else if apierrors.IsNotFound(previousErr) {
		controller.Registry.Remove(spec.Hostname)
	}
	return err
}

func (controller *Controller) report(
	ctx context.Context, endpoint *galacticv1alpha1.MASQUEEndpoint, applyErr error,
) error {
	var instance galacticv1alpha1.EdgeInstance
	name := "ei-" + controller.PodUID
	key := client.ObjectKey{Namespace: controller.Namespace, Name: name}
	if err := controller.Client.Get(ctx, key, &instance); err != nil {
		return err
	}
	if instance.Spec.PodUID != controller.PodUID || instance.Spec.ProviderRef.Name != controller.Provider {
		return errors.New("instance identity does not match provider")
	}
	var lease coordinationv1.Lease
	if err := controller.Client.Get(ctx, key, &lease); err != nil {
		return err
	}
	heartbeat := metav1.NewTime(time.Now().UTC().Truncate(time.Second))
	if !metav1.IsControlledBy(&lease, &instance) || lease.Spec.AcquireTime == nil ||
		lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity == "" ||
		!heartbeat.After(instance.CreationTimestamp.Time) || !heartbeat.After(lease.Spec.AcquireTime.Time) {
		return errors.New("instance lease is missing or acknowledgment predates acquisition")
	}
	status := galacticv1alpha1.MASQUEEndpointInstanceStatus{
		InstanceName:     name,
		ObservedRevision: endpoint.Spec.Revision, LastHeartbeatTime: heartbeat, State: stateDisabled, ForwardingStopped: true,
	}
	if current, ok := controller.Registry.Current(endpoint.Spec.Hostname); ok {
		status.AppliedRevision = current.Revision
		status.AppliedCertificateRevision = current.CertificateRef.Revision
		status.State, status.ForwardingStopped = stateApplied, false
	} else if applyErr == nil {
		status.AppliedRevision = endpoint.Spec.Revision
	}
	if applyErr != nil {
		status.State, status.Message = stateError, applyErr.Error()
	}
	if status.State == stateApplied && controller.Ready != nil && !controller.Ready() {
		status.State, status.Message = stateError, "provider instance is not ready"
	}
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var currentInstance galacticv1alpha1.EdgeInstance
		var currentLease coordinationv1.Lease
		if err := controller.Client.Get(ctx, key, &currentInstance); err != nil {
			return err
		}
		if err := controller.Client.Get(ctx, key, &currentLease); err != nil {
			return err
		}
		if currentInstance.UID != instance.UID || !sameLease(&currentLease, &lease) {
			return errors.New("instance or lease changed before acknowledgment")
		}
		floor, err := controller.acknowledgmentFloor(ctx, &currentInstance, &currentLease)
		if err != nil {
			return err
		}
		var latest galacticv1alpha1.MASQUEEndpoint
		if err := controller.Client.Get(ctx, client.ObjectKeyFromObject(endpoint), &latest); err != nil {
			return err
		}
		if latest.UID != endpoint.UID || latest.Spec != endpoint.Spec {
			return errors.New("endpoint changed before acknowledgment")
		}
		found := false
		for index := range latest.Status.Instances {
			if latest.Status.Instances[index].InstanceName == name {
				if unchanged(latest.Status.Instances[index], status, floor) {
					return nil
				}
				latest.Status.Instances[index] = status
				found = true
				break
			}
		}
		if !found {
			latest.Status.Instances = append(latest.Status.Instances, status)
		}
		if !heartbeat.After(floor) {
			return errors.New("acknowledgment does not follow the instance, its lease or its listener attachment")
		}
		return controller.Client.Status().Update(ctx, &latest)
	})
}

// acknowledgmentFloor is the latest of the instance's creation, the Lease's
// acquisition and the listener attachment's creation, which a readiness
// consumer requires an acknowledgment to follow strictly. A missing
// attachment sets no floor: its creation wakes the controller.
func (controller *Controller) acknowledgmentFloor(ctx context.Context, instance *galacticv1alpha1.EdgeInstance,
	lease *coordinationv1.Lease) (time.Time, error) {
	floor := instance.CreationTimestamp.Time
	if at := lease.Spec.AcquireTime.Time; at.After(floor) {
		floor = at
	}
	if controller.ListenerAttachment == nil {
		return floor, nil
	}
	name := controller.ListenerAttachment()
	if name == "" {
		return floor, nil
	}
	var attachment galacticv1alpha1.EdgeAttachment
	err := controller.Client.Get(ctx, client.ObjectKey{Namespace: controller.Namespace, Name: name}, &attachment)
	switch {
	case apierrors.IsNotFound(err):
		return floor, nil
	case err != nil:
		return time.Time{}, err
	}
	if at := attachment.CreationTimestamp.Time; at.After(floor) {
		floor = at
	}
	return floor, nil
}

// unchanged reports whether the acknowledgment on record already says what
// status says, so writing it would only move the heartbeat. The recorded
// heartbeat must still be strictly after floor, the latest of the instance's
// creation, its Lease's acquisition and its listener attachment's creation,
// since the readiness consumers reject an acknowledgment that does not
// follow each. A takeover or a new attachment therefore rewrites it.
// Liveness is the Lease's renewal, not this timestamp.
func unchanged(recorded, status galacticv1alpha1.MASQUEEndpointInstanceStatus, floor time.Time) bool {
	at := recorded.LastHeartbeatTime
	recorded.LastHeartbeatTime, status.LastHeartbeatTime = metav1.Time{}, metav1.Time{}
	return recorded == status && at.After(floor)
}

// syncTimeout bounds one synchronization pass.
const syncTimeout = 3 * time.Second

// Run synchronizes when a watch of the endpoints or of a Secret they reference
// reports a change, when Poke is called, and again after a pass that failed
// has waited out its backoff. It does not poll. The provider may not list or
// watch Secrets or ConfigMaps as a whole, so it reads them by name, and
// watches each referenced Secret by name, which its operator authorizes with
// the names it grants get on. The fence's writer annotates the endpoint when
// its fence accepts a revision (FenceAnnotation), which the endpoint watch
// reports. While a watch is down, the registry stops serving what rests on
// it: the endpoint watch takes every entry down, a Secret's only the entries
// whose certificate came from it, within MaxStaleness.
func (controller *Controller) Run(ctx context.Context) {
	watcher, ok := controller.Client.(client.WithWatch)
	if !ok {
		panic("endpoints: Controller.Client cannot watch")
	}
	controller.watcher, controller.runCtx = watcher, ctx
	controller.Registry.UseSecretWatches(&controller.secrets)
	trigger := controller.trigger()
	set := wake.NewSet(watcher, func() {
		controller.Registry.Noted()
		trigger.Fire()
	}, controller.watches()...)
	set.Changed = func() {
		controller.Registry.Wake()
		controller.changed()
	}
	controller.Registry.UseWatches(set)
	controller.Registry.SetOnChange(controller.changed)
	set.Start(ctx)
	(&wake.Loop{Trigger: trigger, Backoff: controller.Retry, Pass: func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(ctx, syncTimeout)
		defer cancel()
		// A kind whose CRD was missing at start is watched once it exists.
		set.Reopen()
		return controller.Sync(ctx)
	}}).Run(ctx)
}

// watches are the objects whose changes a pass reads: the endpoints only.
func (controller *Controller) watches() []*wake.Watch {
	return []*wake.Watch{{List: &galacticv1alpha1.MASQUEEndpointList{},
		Options: []client.ListOption{client.InNamespace(controller.Namespace)}, IgnoreStatus: true}}
}

func Resolve(ctx context.Context, reader client.Reader, namespace, provider string,
	ref *galacticv1alpha1.MASQUEEndpointReference) (*galacticv1alpha1.MASQUEEndpoint, error) {
	if ref == nil {
		return nil, nil
	}
	if ref.Namespace != namespace || ref.Name == "" {
		return nil, RefusalError("endpoint reference outside authority namespace")
	}
	var endpoint galacticv1alpha1.MASQUEEndpoint
	if err := reader.Get(ctx, client.ObjectKey{Namespace: ref.Namespace, Name: ref.Name}, &endpoint); err != nil {
		return nil, err
	}
	if !endpoint.Spec.Enabled || !endpoint.DeletionTimestamp.IsZero() ||
		provider != "" && endpoint.Spec.Provider != provider {
		return nil, RefusalError("endpoint disabled or provider mismatched")
	}
	var registrations galacticv1alpha1.MASQUEEndpointList
	if err := reader.List(ctx, &registrations, client.InNamespace(namespace)); err != nil {
		return nil, err
	}
	for _, other := range registrations.Items {
		if other.Name != endpoint.Name && other.Spec.Hostname == endpoint.Spec.Hostname {
			return nil, RefusalError("duplicate hostname")
		}
	}
	if err := acceptedFence(ctx, reader, &endpoint); err != nil {
		return nil, err
	}
	return &endpoint, nil
}

func acceptedFence(ctx context.Context, reader client.Reader, endpoint *galacticv1alpha1.MASQUEEndpoint) error {
	var config corev1.ConfigMap
	key := client.ObjectKey{Namespace: endpoint.Namespace, Name: FenceName(endpoint.Spec.Hostname)}
	if err := reader.Get(ctx, key, &config); err != nil {
		return err
	}
	var fence Fence
	if err := json.Unmarshal([]byte(config.Data["fence.json"]), &fence); err != nil {
		return fmt.Errorf("%w: %w", RefusalError("endpoint fence does not decode"), err)
	}
	if fence.Removed != !endpoint.DeletionTimestamp.IsZero() || fence.Name != endpoint.Name ||
		fence.ObjectUID != string(endpoint.UID) || fence.Spec != endpoint.Spec {
		return RefusalError("endpoint revision not accepted")
	}
	return nil
}

func sameLease(current, previous *coordinationv1.Lease) bool {
	return current.UID == previous.UID && current.Spec.AcquireTime != nil &&
		current.Spec.AcquireTime.Equal(previous.Spec.AcquireTime) && current.Spec.HolderIdentity != nil &&
		previous.Spec.HolderIdentity != nil && *current.Spec.HolderIdentity == *previous.Spec.HolderIdentity
}
