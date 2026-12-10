// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package edgeprovider runs one tailnet provider instance on the Galactic
// Edge provider contract. It registers the pod's EdgeInstance and holds its
// lease, requests one PacketAccess attachment for each tailnet EdgeService
// of its provider, and runs one engine (internal/edge/tailnet/datapath) per
// programmed attachment. On shutdown it stops forwarding, then releases its
// routes, deletes its attachments and releases its lease.
//
// In hosted mode it serves Tailnets: its engines register with
// tailnet-control, and it claims the EdgeRoute of each shard assigned to
// its slot. In external mode it serves ExternalTailnets: its engines join
// the customer's tailnet with the copied auth key, it claims the EdgeRoute
// for the tailnet prefix only while the tailnet makes its engine the
// primary subnet router, and it reports each engine's state in an
// ExternalTailnetReport (external.go).
package edgeprovider

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/claim"
	"go.datum.net/galactic/internal/edge/provider"
	"go.datum.net/galactic/internal/edge/tailnet"
	"go.datum.net/galactic/internal/edge/tailnet/datapath"
	"go.datum.net/galactic/internal/edge/tailnet/external"
)

// ContractVersion is the provider contract version the attachments request.
const ContractVersion = "v1alpha1"

// PacketAccess is the capability the attachments request, at version
// capabilityVersion. The tailnet's EdgeService also grants
// PrefixReachability, which the route claims use.
const (
	PacketAccess      = "PacketAccess"
	capabilityVersion = "v1"
)

// Pod identifies the pod the provider runs in.
type Pod struct {
	Namespace, Name, UID, Node, BootID string
	// RunAsUser and RunAsGroup own the packet devices the provider opens.
	RunAsUser, RunAsGroup int64
}

// Engine is one attachment's running engine.
type Engine interface {
	Netmap(ctx context.Context) (datapath.Netmap, error)
	InPoll() bool
	SetRoutes(ctx context.Context, routes []netip.Prefix) error
	Close() error
}

// loggerOut is an engine that can log its node out of the tailnet. In
// external mode the provider logs an engine out before closing it, so the
// customer's tailnet drops the node at once.
type loggerOut interface {
	Logout(ctx context.Context) error
}

// Mode is which kind of tailnet a provider serves.
type Mode string

const (
	// ModeHosted serves Tailnets, whose control server is tailnet-control.
	ModeHosted Mode = "hosted"
	// ModeExternal serves ExternalTailnets, tailnets the customer runs on
	// Tailscale's service.
	ModeExternal Mode = "external"
)

// EngineParams are what an attachment's engine starts with.
type EngineParams struct {
	// Tailnet is the tailnet the engine registers into: a Tailnet in
	// hosted mode, an ExternalTailnet in external mode.
	Tailnet types.NamespacedName
	// Attachment names the attachment, for the engine's state directory
	// and, in hosted mode, its hostname.
	Attachment string
	TUN        *datapath.TUN
	// Routes are what the engine advertises: in hosted mode the tailnet's
	// destinations, in external mode the gVPC prefixes.
	Routes []netip.Prefix

	// The rest are set in external mode only. ControlURL is the tailnet's
	// control server, AuthKey the customer's auth key, Tags the ACL tags
	// the node requests and Hostname its name in the tailnet.
	ControlURL string
	AuthKey    string
	Tags       []string
	Hostname   string
}

// Config configures a Provider.
type Config struct {
	// Client must read from the API server, not a cache, as the pod's
	// ServiceAccount.
	Client client.Client
	// Provider is the EdgeProvider the pod runs as.
	Provider string
	// Mode is the kind of tailnet the provider serves. Empty is
	// ModeHosted.
	Mode Mode
	Pod  Pod
	// Slot is this pod's ordinal among Slots provider pods. Slot i holds
	// shard j of every tailnet when j mod Slots is i.
	Slot, Slots int
	// SlotListener attaches the pod to its slot's public listener. While
	// it is set, the pod holds shards only while that listener reports the
	// pod's attachment serving.
	SlotListener SlotConfig
	// Claims holds the instance's lease. Its Store must be a
	// provider.InstanceStore in Pod.Namespace. Its Clock is the clock every
	// deadline is read on.
	Claims *claim.Instance
	// OpenDevice opens an attachment's packet device.
	OpenDevice func(name string) (datapath.PacketDevice, error)
	// StartEngine starts an attachment's engine.
	StartEngine func(ctx context.Context, p EngineParams) (Engine, error)
	// DeviceLease is how long a device forwards after the netmap stream
	// last renewed it. Zero uses datapath.DefaultDeviceLease.
	DeviceLease time.Duration
	// MTU is the MTU the engines are told. Zero uses datapath.DefaultMTU.
	MTU int
	// Tick is how often attachments, routes and devices reconcile. Zero
	// uses one second.
	Tick time.Duration
	// Renew is how often the lease renews. Zero uses five seconds.
	Renew time.Duration
	// EngineTimeout bounds an engine's start. Zero uses 30 seconds.
	EngineTimeout time.Duration
	// Now is the wall clock devices expire on. Nil uses time.Now.
	Now func() time.Time
	Log *slog.Logger
}

// Provider is one tailnet provider instance.
type Provider struct {
	cfg  Config
	log  *slog.Logger
	inst *galacticv1alpha1.EdgeInstance

	// registerWait is how long register waits after the nth forbidden
	// EdgeInstance create in a row. Tests shorten it.
	registerWait func(n int) time.Duration

	mu          sync.Mutex
	lease       *claim.Lease
	attachments map[types.UID]*attachment
	slot        slotState
}

// attachment is the instance's state for one tailnet EdgeService.
type attachment struct {
	svc     types.NamespacedName
	svcUID  types.UID
	tailnet types.NamespacedName
	name    string
	uid     types.UID
	vpcUID  string
	// programmed identifies the host state the engine was started on.
	programmed string
	refusal    string
	engine     Engine
	tun        *datapath.TUN
	routes     []netip.Prefix
	// claimed are the shards whose route this attachment claimed, and
	// held those core accepted. In external mode the only one is the
	// tailnet prefix.
	claimed map[netip.Prefix]bool
	held    map[netip.Prefix]bool
	// ext is the attachment's external mode state.
	ext externalState
}

// New checks cfg and returns a Provider.
func New(cfg Config) (*Provider, error) {
	switch {
	case cfg.Client == nil || cfg.Claims == nil || cfg.OpenDevice == nil || cfg.StartEngine == nil:
		return nil, errors.New("edgeprovider: Client, Claims, OpenDevice and StartEngine are required")
	case cfg.Provider == "" || cfg.Pod.Namespace == "" || cfg.Pod.UID == "" || cfg.Pod.Node == "":
		return nil, errors.New("edgeprovider: the provider and the pod's namespace, UID and node are required")
	case cfg.Slots < 1 || cfg.Slot < 0 || cfg.Slot >= cfg.Slots:
		return nil, fmt.Errorf("edgeprovider: slot %d of %d", cfg.Slot, cfg.Slots)
	case cfg.SlotListener.enabled() && (cfg.SlotListener.ListenHealth == nil || cfg.SlotListener.HealthPort == 0):
		return nil, errors.New("edgeprovider: a slot listener needs ListenHealth and a health port")
	}
	switch cfg.Mode {
	case "":
		cfg.Mode = ModeHosted
	case ModeHosted:
	case ModeExternal:
		// External engines dial out and traverse NAT through Tailscale's
		// relays, so they take no public listener.
		if cfg.SlotListener.enabled() {
			return nil, errors.New("edgeprovider: external mode takes no slot listener")
		}
	default:
		return nil, fmt.Errorf("edgeprovider: unknown mode %q", cfg.Mode)
	}
	if cfg.Tick <= 0 {
		cfg.Tick = time.Second
	}
	if cfg.Renew <= 0 {
		cfg.Renew = 5 * time.Second
	}
	if cfg.EngineTimeout <= 0 {
		cfg.EngineTimeout = 30 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Provider{cfg: cfg, log: cfg.Log, registerWait: registerBackoff,
		attachments: map[types.UID]*attachment{}}, nil
}

// Run registers the instance and serves until ctx ends, then shuts down
// within shutdown's context. While the provider is not yet approved, so
// creating its EdgeInstance is forbidden, it retries the create and
// reports not ready. It returns early only when the instance can never
// register or hold its lease.
func (p *Provider) Run(ctx context.Context, shutdown func() (context.Context, context.CancelFunc)) error {
	inst, err := p.register(ctx)
	if err != nil {
		return fmt.Errorf("register EdgeInstance: %w", err)
	}
	if inst == nil {
		// ctx ended before the instance registered: nothing to release.
		return nil
	}
	p.inst = inst
	p.log.Info("instance registered", "instance", inst.Name, "slot", p.cfg.Slot, "slots", p.cfg.Slots)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	leaseErr := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Go(func() { leaseErr <- p.holdLease(runCtx) })

	t := time.NewTicker(p.cfg.Tick)
	defer t.Stop()
	var runErr error
loop:
	for {
		p.reconcile(runCtx)
		select {
		case <-ctx.Done():
			break loop
		case runErr = <-leaseErr:
			break loop
		case <-t.C:
		}
	}
	cancel()
	wg.Wait()
	sctx, scancel := shutdown()
	defer scancel()
	return errors.Join(runErr, p.shutdown(sctx))
}

// register creates the instance's EdgeInstance. Until the operator applies
// the provider's EdgeProviderApproval, the pod's ServiceAccount has no
// provider role, so the create is forbidden: register then retries after
// registerWait, rather than exiting and restarting the pod. Any other
// error is returned. It returns nil and no error when ctx ends first.
func (p *Provider) register(ctx context.Context) (*galacticv1alpha1.EdgeInstance, error) {
	for n := 1; ; n++ {
		inst, err := provider.CreateInstance(ctx, p.cfg.Client, provider.NewInstance(p.cfg.Pod.Namespace,
			p.cfg.Provider, p.cfg.Pod.Name, p.cfg.Pod.UID, p.cfg.Pod.Node, p.cfg.Pod.BootID))
		switch {
		case err == nil:
			return inst, nil
		case ctx.Err() != nil:
			return nil, nil
		case !apierrors.IsForbidden(err):
			return nil, err
		}
		wait := p.registerWait(n)
		if n == 1 {
			p.log.Warn("EdgeInstance create forbidden; waiting for the provider's approval",
				"provider", p.cfg.Provider, "retry", wait, "error", err)
		} else {
			p.log.Debug("EdgeInstance create still forbidden", "attempt", n, "retry", wait, "error", err)
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, nil
		case <-t.C:
		}
	}
}

// registerBackoff is how long to wait after the nth forbidden EdgeInstance
// create in a row: one second, doubling to 30 seconds.
func registerBackoff(n int) time.Duration {
	d := time.Second
	for i := 1; i < n && d < 30*time.Second; i++ {
		d *= 2
	}
	return min(d, 30*time.Second)
}

// Ready reports whether the instance holds its lease and serves every
// attachment it requested. An instance still waiting to register holds no
// lease, so it is not ready. In external mode an attachment whose tailnet
// refused its key, or that has no key, does not count: only the customer
// can fix that, and the instance's report says so.
func (p *Provider) Ready() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lease == nil || !p.lease.Valid(p.cfg.Claims.Clock()) {
		return false
	}
	for _, a := range p.attachments {
		if a.engine == nil && a.ext.rejection == "" {
			return false
		}
	}
	return true
}

// holdLease acquires the instance's lease and renews it every Renew,
// until ctx ends. It returns an error only when the lease can never be
// held.
func (p *Provider) holdLease(ctx context.Context) error {
	t := time.NewTicker(p.cfg.Renew)
	defer t.Stop()
	for {
		if err := p.stepLease(ctx); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

func (p *Provider) stepLease(ctx context.Context) error {
	p.mu.Lock()
	cur := p.lease
	p.mu.Unlock()
	if cur != nil && !cur.Valid(p.cfg.Claims.Clock()) {
		p.log.Warn("lease expired", "epoch", cur.Epoch)
		p.setLease(nil)
		cur = nil
	}
	if cur == nil {
		l, err := p.cfg.Claims.Acquire(ctx, p.inst.Name)
		switch {
		case errors.Is(err, provider.ErrNameTaken):
			return err
		case err != nil:
			p.log.Debug("lease not yet acquired", "reason", err)
			return nil
		}
		p.log.Info("lease acquired", "epoch", l.Epoch)
		p.setLease(&l)
		return nil
	}
	l, err := p.cfg.Claims.Renew(ctx, *cur)
	switch {
	case errors.Is(err, claim.ErrLost):
		p.log.Warn("lease lost", "epoch", cur.Epoch, "reason", err)
		p.setLease(nil)
	case err != nil:
		p.log.Warn("lease renewal failed; forwarding continues until its deadline", "error", err)
	default:
		p.setLease(&l)
	}
	return nil
}

// setLease records l as held, or nothing held, and moves every engine's
// forwarding deadline to the lease's. Losing the lease stops every
// engine's forwarding at once.
func (p *Provider) setLease(l *claim.Lease) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lease = l
	for _, a := range p.attachments {
		p.gateLocked(a)
	}
}

// gateLocked sets a's forwarding deadline from the lease. The caller holds
// p.mu.
func (p *Provider) gateLocked(a *attachment) {
	if a.tun == nil {
		return
	}
	if p.lease == nil {
		// Every shard's claim was under the lost epoch: drop the devices
		// too, so none forwards again before its shard is accepted anew.
		a.tun.Table().SetForwarding(false)
		a.tun.Table().Update(nil, false)
		clear(a.held)
		return
	}
	if p.cfg.Mode == ModeExternal && (!a.ext.routePrefix.IsValid() || !a.held[a.ext.routePrefix]) {
		// An external attachment forwards only while core accepts its
		// claim on the route for its prefix (externalRoute).
		a.tun.Table().SetForwarding(false)
		return
	}
	a.tun.Table().ForwardUntil(p.lease.Deadline)
}

func (p *Provider) currentLease() *claim.Lease {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lease == nil {
		return nil
	}
	l := *p.lease
	return &l
}

// ownerKind is the kind that controls the EdgeServices the provider serves.
func (p *Provider) ownerKind() string {
	if p.cfg.Mode == ModeExternal {
		return external.Kind
	}
	return tailnet.TailnetKind
}

// reconcile makes one pass over the pod's slot attachment and the
// provider's tailnet EdgeServices.
func (p *Provider) reconcile(ctx context.Context) {
	if p.cfg.SlotListener.enabled() {
		if err := p.reconcileSlot(ctx); err != nil {
			p.log.Debug("slot not serving", "error", err)
		}
	}
	var list galacticv1alpha1.EdgeServiceList
	if err := p.cfg.Client.List(ctx, &list); err != nil {
		p.log.Warn("could not list EdgeServices", "error", err)
		if p.cfg.Mode == ModeExternal {
			// Lease renewals go on while discovery fails, so an attachment
			// that lost primary must not keep forwarding on its old claim.
			p.dropLostPrimaries(ctx)
		}
		return
	}
	seen := map[types.UID]bool{}
	for i := range list.Items {
		svc := &list.Items[i]
		owner := metav1.GetControllerOf(svc)
		if svc.Spec.ProviderRef.Name != p.cfg.Provider || owner == nil || owner.Kind != p.ownerKind() ||
			owner.APIVersion != galacticv1alpha1.GroupVersion.String() || svc.DeletionTimestamp != nil {
			continue
		}
		seen[svc.UID] = true
		p.mu.Lock()
		a := p.attachments[svc.UID]
		if a == nil {
			a = &attachment{
				svc: client.ObjectKeyFromObject(svc), svcUID: svc.UID,
				tailnet: types.NamespacedName{Namespace: svc.Namespace, Name: owner.Name},
				name:    provider.AttachmentName(string(svc.UID), p.cfg.Pod.UID),
				vpcUID:  svc.Spec.VPCRef.UID, claimed: map[netip.Prefix]bool{}, held: map[netip.Prefix]bool{},
			}
			p.attachments[svc.UID] = a
		}
		p.mu.Unlock()
		reconcile := p.reconcileAttachment
		if p.cfg.Mode == ModeExternal {
			reconcile = p.reconcileExternal
		}
		if err := reconcile(ctx, a, owner.UID); err != nil {
			p.log.Warn("attachment reconcile failed", "attachment", a.name, "service", a.svc, "error", err)
		}
	}
	p.mu.Lock()
	var gone []*attachment
	for uid, a := range p.attachments {
		if !seen[uid] {
			gone = append(gone, a)
		}
	}
	p.mu.Unlock()
	for _, a := range gone {
		p.log.Info("service gone; removing its attachment", "attachment", a.name, "service", a.svc)
		p.stopEngine(a)
		if err := p.releaseRoutes(ctx, a); err != nil {
			p.log.Warn("could not release routes", "attachment", a.name, "error", err)
		}
		if err := p.deleteAttachment(ctx, a); err != nil {
			p.log.Warn("could not delete attachment", "attachment", a.name, "error", err)
			continue
		}
		if err := p.deleteReport(ctx, a); err != nil {
			p.log.Warn("could not delete report", "attachment", a.name, "error", err)
			continue
		}
		p.mu.Lock()
		delete(p.attachments, a.svcUID)
		p.mu.Unlock()
	}
}

func (p *Provider) reconcileAttachment(ctx context.Context, a *attachment, tailnetUID types.UID) error {
	var tn galacticv1alpha1.Tailnet
	if err := p.cfg.Client.Get(ctx, a.tailnet, &tn); err != nil {
		p.stopEngine(a)
		return fmt.Errorf("read tailnet %s: %w", a.tailnet, err)
	}
	if tn.UID != tailnetUID {
		p.stopEngine(a)
		return fmt.Errorf("tailnet %s is not the EdgeService's owner", a.tailnet)
	}
	att, err := p.ensureAttachment(ctx, a)
	if err != nil || att == nil {
		return err
	}
	ep := EngineParams{Tailnet: a.tailnet, Attachment: a.name, Routes: destinations(&tn)}
	if err := p.serve(ctx, a, att, ep); err != nil || a.engine == nil {
		return err
	}
	p.reconcileRoutes(ctx, a, &tn)
	return p.reconcileDevices(ctx, a, &tn)
}

// ensureAttachment reads a's EdgeAttachment, creating it when missing. It
// returns nil while there is no attachment to serve.
func (p *Provider) ensureAttachment(ctx context.Context, a *attachment) (*galacticv1alpha1.EdgeAttachment, error) {
	var att galacticv1alpha1.EdgeAttachment
	err := p.cfg.Client.Get(ctx, client.ObjectKey{Namespace: p.cfg.Pod.Namespace, Name: a.name}, &att)
	if apierrors.IsNotFound(err) {
		if a.engine != nil {
			p.log.Warn("attachment deleted", "attachment", a.name)
		}
		p.stopEngine(a)
		created, err := provider.CreateAttachment(ctx, p.cfg.Client, p.attachmentRequest(a))
		if err != nil {
			return nil, fmt.Errorf("request attachment %s: %w", a.name, err)
		}
		p.log.Info("attachment requested", "attachment", created.Name, "service", a.svc)
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s := att.Spec
	if s.PodUID != p.cfg.Pod.UID || s.ProviderRef.Name != p.cfg.Provider || s.ServiceRef.UID != string(a.svcUID) ||
		s.InstanceRef.Name != p.inst.Name {
		p.stopEngine(a)
		return nil, fmt.Errorf("%w: EdgeAttachment %s names pod %q and service %q", provider.ErrNameTaken, att.Name,
			s.PodUID, s.ServiceRef.UID)
	}
	if a.uid != "" && a.uid != att.UID {
		p.stopEngine(a)
	}
	a.uid = att.UID
	if c := meta.FindStatusCondition(att.Status.Conditions, galacticv1alpha1.EdgeAttachmentAdmitted); c != nil &&
		c.Status == metav1.ConditionFalse {
		p.stopEngine(a)
		if a.refusal != c.Reason {
			a.refusal = c.Reason
			p.log.Warn("attachment refused", "attachment", att.Name, "reason", c.Reason, "message", c.Message)
		}
		return nil, nil
	}
	a.refusal = ""
	if att.DeletionTimestamp != nil ||
		meta.IsStatusConditionTrue(att.Status.Conditions, galacticv1alpha1.EdgeAttachmentDraining) ||
		!meta.IsStatusConditionTrue(att.Status.Conditions, galacticv1alpha1.EdgeAttachmentProgrammed) {
		p.stopEngine(a)
		p.setReady(ctx, &att, false, "NotProgrammed", "waiting for galactic-edge to program the attachment")
		return nil, nil
	}
	return &att, nil
}

func (p *Provider) attachmentRequest(a *attachment) *galacticv1alpha1.EdgeAttachment {
	return &galacticv1alpha1.EdgeAttachment{
		ObjectMeta: metav1.ObjectMeta{Namespace: p.cfg.Pod.Namespace, Name: a.name},
		Spec: galacticv1alpha1.EdgeAttachmentSpec{
			ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: p.cfg.Provider},
			ServiceRef: galacticv1alpha1.EdgeServiceReference{Namespace: a.svc.Namespace, Name: a.svc.Name,
				UID: string(a.svcUID)},
			InstanceRef:     galacticv1alpha1.EdgeInstanceReference{Name: p.inst.Name},
			PodUID:          p.cfg.Pod.UID,
			ContractVersion: ContractVersion,
			Capabilities:    []galacticv1alpha1.EdgeCapability{{Name: PacketAccess, Version: capabilityVersion}},
			PacketDevice:    &galacticv1alpha1.EdgePacketDevice{Owner: p.cfg.Pod.RunAsUser, Group: p.cfg.Pod.RunAsGroup},
		},
	}
}

func programmedKey(att *galacticv1alpha1.EdgeAttachment) string {
	return att.Status.HostLink + "/" + att.Status.PacketDevice + "/" + att.Status.Address
}

// serve starts a's engine on the programmed attachment with ep, restarting
// it when galactic-edge reprograms the attachment, and keeps its routes
// at ep.Routes. serve sets ep.TUN.
func (p *Provider) serve(ctx context.Context, a *attachment, att *galacticv1alpha1.EdgeAttachment,
	ep EngineParams) error {
	routes := ep.Routes
	key := programmedKey(att)
	if a.engine != nil && a.programmed == key {
		if !slices.Equal(routes, a.routes) {
			if err := a.engine.SetRoutes(ctx, routes); err != nil {
				return err
			}
			a.routes = routes
		}
		return nil
	}
	p.stopEngine(a)
	var err error
	switch {
	case att.Status.PacketDevice == "":
		err = errors.New("the attachment is programmed without a packet device")
	case att.Status.NodeName != p.cfg.Pod.Node:
		err = fmt.Errorf("the attachment is on node %q, not this pod's", att.Status.NodeName)
	}
	if err != nil {
		p.setReady(ctx, att, false, "DataPlaneFailed", err.Error())
		return err
	}
	dev, err := p.cfg.OpenDevice(att.Status.PacketDevice)
	if err != nil {
		p.setReady(ctx, att, false, "DataPlaneFailed", err.Error())
		return fmt.Errorf("open packet device %s: %w", att.Status.PacketDevice, err)
	}
	tun := datapath.NewTUN(dev, att.Status.PacketDevice, p.cfg.MTU,
		datapath.NewTable(datapath.Clock(p.cfg.Claims.Clock), p.cfg.DeviceLease))
	if p.cfg.Mode == ModeExternal {
		// Check peers, not devices, from the engine's first packet. No
		// peer forwards until the netmap lists it.
		tun.Table().SetExternal(datapath.External{Advertised: routes})
	}
	ectx, cancel := context.WithTimeout(ctx, p.cfg.EngineTimeout)
	defer cancel()
	ep.TUN = tun
	engine, err := p.cfg.StartEngine(ectx, ep)
	if err != nil {
		_ = tun.Close()
		p.setReady(ctx, att, false, "DataPlaneFailed", err.Error())
		return err
	}
	p.mu.Lock()
	a.engine, a.tun, a.programmed, a.routes = engine, tun, key, routes
	p.gateLocked(a)
	p.mu.Unlock()
	p.setReady(ctx, att, true, "Serving", "the provider is serving the attachment")
	p.log.Info("serving attachment", "attachment", att.Name, "device", att.Status.PacketDevice, "tailnet", a.tailnet)
	return nil
}

// stopEngine stops a's engine, which stops its forwarding first. In
// external mode it then releases a's route claim before logging the node
// out, so the gVPC route never names a node that has left the tailnet.
func (p *Provider) stopEngine(a *attachment) {
	p.mu.Lock()
	e, tun := a.engine, a.tun
	a.engine, a.tun, a.programmed, a.routes = nil, nil, "", nil
	a.ext.aclDenied = 0
	clear(a.held)
	p.mu.Unlock()
	if tun != nil {
		tun.Table().SetForwarding(false)
	}
	if p.cfg.Mode == ModeExternal {
		ctx, cancel := context.WithTimeout(context.Background(), logoutTimeout)
		if err := p.releaseRoutes(ctx, a); err != nil {
			p.log.Warn("could not release the route claim; it stands until another instance claims the route",
				"attachment", a.name, "error", err)
		}
		cancel()
	}
	if lo, ok := e.(loggerOut); ok && p.cfg.Mode == ModeExternal {
		ctx, cancel := context.WithTimeout(context.Background(), logoutTimeout)
		if err := lo.Logout(ctx); err != nil {
			p.log.Warn("engine logout failed; the tailnet removes the node once it is offline",
				"attachment", a.name, "error", err)
		}
		cancel()
	}
	if e != nil {
		_ = e.Close()
		p.log.Info("engine stopped", "attachment", a.name)
	}
	if tun != nil {
		_ = tun.Close()
	}
}

// reconcileRoutes claims the route of every shard assigned to this slot
// while the lease is held, and records which core accepted. While the
// slot listener does not report this pod serving, devices could not reach
// it, so it releases every shard instead. Shards are assigned to slots by
// index, so they stay unclaimed until this pod's backend serves again.
func (p *Provider) reconcileRoutes(ctx context.Context, a *attachment, tn *galacticv1alpha1.Tailnet) {
	l := p.currentLease()
	if l == nil {
		return
	}
	if !p.mayHoldShards() {
		p.mu.Lock()
		clear(a.held)
		claimed := len(a.claimed)
		p.mu.Unlock()
		if claimed > 0 {
			p.log.Info("releasing shards: the slot listener does not report this pod serving", "attachment", a.name)
			if err := p.releaseRoutes(ctx, a); err != nil {
				p.log.Warn("could not release routes", "attachment", a.name, "error", err)
			}
		}
		return
	}
	shards, err := assignedShards(tn, p.cfg.Slot, p.cfg.Slots)
	if err != nil {
		p.log.Warn("could not derive shards", "tailnet", a.tailnet, "error", err)
		return
	}
	held := map[netip.Prefix]bool{}
	for _, s := range shards {
		ok, err := p.claimShard(ctx, a, s, *l)
		if err != nil {
			if !apierrors.IsConflict(err) && !apierrors.IsAlreadyExists(err) {
				p.log.Warn("route claim failed", "shard", s, "error", err)
			}
			continue
		}
		held[s] = ok
	}
	p.mu.Lock()
	if p.lease != nil && p.lease.Epoch == l.Epoch {
		a.held = held
	}
	p.mu.Unlock()
}

// claimShard claims shard's route for a under l and reports whether core
// accepted the claim.
func (p *Provider) claimShard(ctx context.Context, a *attachment, shard netip.Prefix, l claim.Lease) (bool, error) {
	var r galacticv1alpha1.EdgeRoute
	err := p.cfg.Client.Get(ctx, client.ObjectKey{Namespace: p.cfg.Pod.Namespace,
		Name: provider.RouteName(a.vpcUID, shard)}, &r)
	if apierrors.IsNotFound(err) {
		created := provider.NewRoute(p.cfg.Pod.Namespace, p.cfg.Provider, a.vpcUID, shard)
		if err := p.cfg.Client.Create(ctx, created); err != nil {
			return false, err
		}
		r = *created
	} else if err != nil {
		return false, err
	}
	if r.Spec.ProviderRef.Name != p.cfg.Provider || r.Spec.VPCUID != a.vpcUID || r.Spec.Prefix != shard.String() {
		return false, fmt.Errorf("route %s names another provider, VPC or prefix", r.Name)
	}
	// Recorded before the write: a write cut by cancellation may still have
	// been stored, and shutdown releases only what is recorded. Releasing a
	// route this instance does not hold is a no-op.
	p.mu.Lock()
	a.claimed[shard] = true
	p.mu.Unlock()
	if err := provider.Claim(ctx, p.cfg.Client, &r, a.name, p.cfg.Pod.UID, l); err != nil {
		return false, err
	}
	return accepted(&r, a.name, l), nil
}

// accepted reports whether core accepted r's claim for the attachment named
// att under l.
func accepted(r *galacticv1alpha1.EdgeRoute, att string, l claim.Lease) bool {
	acc, cl := r.Status.Accepted, r.Spec.Claim
	return acc != nil && cl != nil && acc.Epoch == cl.Epoch && acc.Attachment == att && acc.Instance == l.Key &&
		acc.InstanceEpoch == int64(l.Epoch) && !cl.Released &&
		meta.IsStatusConditionTrue(r.Status.Conditions, galacticv1alpha1.EdgeRouteAccepted)
}

// reconcileDevices sets a's devices from its engine's netmap and the API.
// While the map stream is up it renews every listed device's lease; while
// it is down it admits no new device and lets the listed ones lapse.
func (p *Provider) reconcileDevices(ctx context.Context, a *attachment, tn *galacticv1alpha1.Tailnet) error {
	p.mu.Lock()
	engine, tun := a.engine, a.tun
	held := make(map[netip.Prefix]bool, len(a.held))
	for s, ok := range a.held {
		if ok {
			held[s] = true
		}
	}
	p.mu.Unlock()
	if engine == nil {
		return nil
	}
	var devices galacticv1alpha1.TailnetDeviceList
	if err := p.cfg.Client.List(ctx, &devices, client.InNamespace(tn.Namespace)); err != nil {
		return fmt.Errorf("list devices: %w", err)
	}
	nm, err := engine.Netmap(ctx)
	if err != nil {
		return fmt.Errorf("read netmap: %w", err)
	}
	ds := joinDevices(tn, nm, devices.Items, held, p.cfg.Now())
	live := engine.InPoll()
	if !live {
		table := tun.Table()
		ds = slices.DeleteFunc(ds, func(d datapath.Device) bool { return !table.Has(d.Address, d.Key) })
	}
	tun.Table().Update(ds, live)
	return nil
}

// setReady writes the attachment's Ready condition, the only one a
// provider sets, when it differs. Failures are logged; the next pass
// writes it again.
func (p *Provider) setReady(ctx context.Context, att *galacticv1alpha1.EdgeAttachment, ready bool, reason,
	msg string) {
	status := metav1.ConditionFalse
	if ready {
		status = metav1.ConditionTrue
	}
	if c := meta.FindStatusCondition(att.Status.Conditions, galacticv1alpha1.EdgeAttachmentReady); c != nil &&
		c.Status == status && c.Reason == reason && c.ObservedGeneration == att.Generation {
		return
	}
	updated := att.DeepCopy()
	meta.SetStatusCondition(&updated.Status.Conditions, metav1.Condition{Type: galacticv1alpha1.EdgeAttachmentReady,
		Status: status, Reason: reason, Message: msg, ObservedGeneration: att.Generation})
	if err := p.cfg.Client.Status().Update(ctx, updated); err != nil {
		p.log.Debug("could not report attachment Ready", "attachment", att.Name, "ready", ready, "error", err)
		return
	}
	*att = *updated
}

// releaseRoutes releases every route a claimed. The engine must already
// have stopped.
func (p *Provider) releaseRoutes(ctx context.Context, a *attachment) error {
	l := p.currentLease()
	p.mu.Lock()
	shards := make([]netip.Prefix, 0, len(a.claimed))
	for s := range a.claimed {
		shards = append(shards, s)
	}
	p.mu.Unlock()
	if l == nil {
		return nil
	}
	var errs []error
	for _, s := range shards {
		var r galacticv1alpha1.EdgeRoute
		err := p.cfg.Client.Get(ctx, client.ObjectKey{Namespace: p.cfg.Pod.Namespace,
			Name: provider.RouteName(a.vpcUID, s)}, &r)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err == nil {
			err = provider.Release(ctx, p.cfg.Client, &r, *l)
		}
		if err != nil && !errors.Is(err, provider.ErrNotHolder) {
			errs = append(errs, fmt.Errorf("release route of %s: %w", s, err))
			continue
		}
		p.mu.Lock()
		delete(a.claimed, s)
		p.mu.Unlock()
	}
	return errors.Join(errs...)
}

// deleteAttachment deletes a's object, with its UID as a precondition so a
// replacement of the same name survives.
func (p *Provider) deleteAttachment(ctx context.Context, a *attachment) error {
	if a.uid == "" {
		return nil
	}
	uid := a.uid
	att := &galacticv1alpha1.EdgeAttachment{ObjectMeta: metav1.ObjectMeta{Namespace: p.cfg.Pod.Namespace, Name: a.name}}
	err := p.cfg.Client.Delete(ctx, att, client.Preconditions{UID: &uid})
	if apierrors.IsConflict(err) {
		return nil
	}
	return client.IgnoreNotFound(err)
}

// shutdown stops forwarding, then releases the routes, deletes the
// attachments and releases the lease, in that order, so no other instance
// takes over a shard while this one still forwards it.
func (p *Provider) shutdown(ctx context.Context) error {
	p.log.Info("shutting down")
	p.mu.Lock()
	all := make([]*attachment, 0, len(p.attachments))
	for _, a := range p.attachments {
		all = append(all, a)
	}
	p.mu.Unlock()
	p.stopSlot(ctx)
	for _, a := range all {
		p.stopEngine(a)
	}
	var errs []error
	for _, a := range all {
		if err := p.releaseRoutes(ctx, a); err != nil {
			errs = append(errs, err)
		}
	}
	for _, a := range all {
		if err := p.deleteAttachment(ctx, a); err != nil {
			errs = append(errs, fmt.Errorf("delete attachment %s: %w", a.name, err))
		}
		if err := p.deleteReport(ctx, a); err != nil {
			errs = append(errs, err)
		}
	}
	if p.cfg.SlotListener.enabled() {
		if err := p.deleteSlotAttachment(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if l := p.currentLease(); l != nil {
		if err := p.cfg.Claims.Release(ctx, *l); err != nil {
			errs = append(errs, fmt.Errorf("release lease: %w", err))
		}
		p.setLease(nil)
	}
	return errors.Join(errs...)
}
