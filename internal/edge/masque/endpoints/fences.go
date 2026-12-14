package endpoints

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/masque/wake"
)

type FenceController struct {
	Client              client.Client
	Namespace, Provider string
	// Retry is the wait before a failed pass is retried. Zero means
	// wake.DefaultBackoff.
	Retry wake.Backoff
}

// Run writes the fences, and signals each on its endpoint, when a watch of
// the endpoints or of the fences reports a change, and again after a pass that failed has waited out its
// backoff. It does not poll.
func (controller *FenceController) Run(ctx context.Context) {
	watcher, ok := controller.Client.(client.WithWatch)
	if !ok {
		panic("endpoints: FenceController.Client cannot watch")
	}
	trigger := wake.NewTrigger()
	in := client.InNamespace(controller.Namespace)
	wake.NewSet(watcher, trigger.Fire,
		&wake.Watch{List: &galacticv1alpha1.MASQUEEndpointList{}, Options: []client.ListOption{in}, IgnoreStatus: true},
		&wake.Watch{List: &corev1.ConfigMapList{}, Options: []client.ListOption{in, client.HasLabels{FenceLabel}}},
	).Start(ctx)
	(&wake.Loop{Trigger: trigger, Backoff: controller.Retry, Pass: func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(ctx, syncTimeout)
		defer cancel()
		return controller.Sync(ctx)
	}}).Run(ctx)
}

func (controller *FenceController) Sync(ctx context.Context) error {
	var registrations galacticv1alpha1.MASQUEEndpointList
	if err := controller.Client.List(ctx, &registrations, client.InNamespace(controller.Namespace)); err != nil {
		return err
	}
	var fences corev1.ConfigMapList
	if err := controller.Client.List(ctx, &fences, client.InNamespace(controller.Namespace),
		client.MatchingLabels{FenceLabel: controller.Provider}); err != nil {
		return err
	}
	seen := map[string]bool{}
	counts := map[string]int{}
	for _, endpoint := range registrations.Items {
		counts[endpoint.Spec.Hostname]++
	}
	var failures []error
	for _, endpoint := range registrations.Items {
		if endpoint.Spec.Provider != controller.Provider {
			continue
		}
		seen[endpoint.Spec.Hostname] = true
		if counts[endpoint.Spec.Hostname] != 1 || ValidateSpec(endpoint.Spec) != nil {
			continue
		}
		removed := !endpoint.DeletionTimestamp.IsZero()
		if err := controller.fence(ctx, &endpoint, removed); err != nil {
			failures = append(failures, err)
		} else if !removed {
			if err := controller.signal(ctx, &endpoint); err != nil {
				failures = append(failures, err)
			}
		}
	}
	for _, config := range fences.Items {
		var previous Fence
		if err := json.Unmarshal([]byte(config.Data["fence.json"]), &previous); err != nil {
			failures = append(failures, err)
			continue
		}
		if !seen[previous.Spec.Hostname] {
			if err := controller.fence(ctx, &galacticv1alpha1.MASQUEEndpoint{
				ObjectMeta: metav1.ObjectMeta{Namespace: controller.Namespace, Name: previous.Name,
					UID: types.UID(previous.ObjectUID)}, Spec: previous.Spec}, true); err != nil {
				failures = append(failures, err)
			}
		}
	}
	return errors.Join(failures...)
}

// signal records on endpoint the revision its fence now accepts. The
// provider may not list or watch ConfigMaps, so it learns that the fence
// exists, or moved to a new revision, from this change of the endpoint, which
// its watch of the endpoints reports. Nothing is written when the annotation
// already holds the revision.
func (controller *FenceController) signal(ctx context.Context, endpoint *galacticv1alpha1.MASQUEEndpoint) error {
	revision := strconv.FormatInt(endpoint.Spec.Revision, 10)
	if endpoint.Annotations[FenceAnnotation] == revision {
		return nil
	}
	patch := client.MergeFrom(endpoint.DeepCopy())
	if endpoint.Annotations == nil {
		endpoint.Annotations = map[string]string{}
	}
	endpoint.Annotations[FenceAnnotation] = revision
	if err := controller.Client.Patch(ctx, endpoint, patch); err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	return nil
}

func (controller *FenceController) fence(
	ctx context.Context, endpoint *galacticv1alpha1.MASQUEEndpoint, removed bool,
) error {
	spec := endpoint.Spec
	var retained corev1.ConfigMapList
	if err := controller.Client.List(ctx, &retained, client.InNamespace(controller.Namespace),
		client.HasLabels{FenceLabel}); err != nil {
		return err
	}
	for _, config := range retained.Items {
		var previous Fence
		if err := json.Unmarshal([]byte(config.Data["fence.json"]), &previous); err != nil {
			return err
		}
		if previous.Name == endpoint.Name && !SameIdentity(previous.Spec, spec) {
			return errors.New("registration name is reserved for another endpoint identity")
		}
	}
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		key := client.ObjectKey{Namespace: controller.Namespace, Name: FenceName(spec.Hostname)}
		var config corev1.ConfigMap
		err := controller.Client.Get(ctx, key, &config)
		missing := apierrors.IsNotFound(err)
		var revokedRevision int64
		if err != nil && !missing {
			return err
		}
		if !missing {
			var previous Fence
			if err := json.Unmarshal([]byte(config.Data["fence.json"]), &previous); err != nil {
				return err
			}
			revokedRevision = previous.RevokedRevision
			if previous.Name != endpoint.Name || !SameIdentity(previous.Spec, spec) || spec.Revision < previous.Spec.Revision ||
				(spec.Revision == previous.Spec.Revision && (spec != previous.Spec || previous.Removed && !removed ||
					previous.ObjectUID != string(endpoint.UID))) {
				return errors.New("obsolete or conflicting endpoint revision")
			}
			if previous.ObjectUID != string(endpoint.UID) {
				revokedRevision = previous.Spec.Revision
			}
			if previous.Spec == spec && previous.Removed == removed {
				return nil
			}
		} else {
			config.ObjectMeta = metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name,
				Labels: map[string]string{FenceLabel: controller.Provider}}
		}
		if removed || !spec.Enabled {
			revokedRevision = spec.Revision
		}
		encoded, err := json.Marshal(Fence{Name: endpoint.Name, ObjectUID: string(endpoint.UID), Spec: spec,
			Removed: removed, RevokedRevision: revokedRevision})
		if err != nil {
			return err
		}
		config.Data = map[string]string{"fence.json": string(encoded)}
		if missing {
			err = controller.Client.Create(ctx, &config)
			if apierrors.IsAlreadyExists(err) {
				return apierrors.NewConflict(corev1.Resource("configmaps"), key.Name, err)
			}
			return err
		}
		return controller.Client.Update(ctx, &config)
	})
}
