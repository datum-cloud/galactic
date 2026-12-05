// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/admission"
	"go.datum.net/galactic/internal/edge/provider"
	"go.datum.net/galactic/internal/edge/tailnet"
)

// DefaultDeviceKeyExpiry is a device registration's lifetime when its
// tailnet sets none.
const DefaultDeviceKeyExpiry = 4320 * time.Hour

func (s *Server) serveRegister(w http.ResponseWriter, r *http.Request) {
	mk, ok := machineKey(r)
	if !ok {
		http.Error(w, "no machine key", http.StatusBadRequest)
		return
	}
	var req tailcfg.RegisterRequest
	if err := readJSON(r, &req); err != nil || req.NodeKey.IsZero() {
		http.Error(w, "bad register request", http.StatusBadRequest)
		return
	}
	res, err := s.register(r.Context(), mk, &req)
	if err != nil {
		if !errors.Is(err, errRefused) {
			s.Log.Error("register failed", "nodeKey", req.NodeKey.ShortString(), "error", err)
			http.Error(w, "registration failed; retry later", http.StatusInternalServerError)
			return
		}
		s.Log.Info("register refused", "nodeKey", req.NodeKey.ShortString(), "reason", err)
		res = &tailcfg.RegisterResponse{Error: err.Error()}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

// register handles one registration. A refusal wraps errRefused.
func (s *Server) register(ctx context.Context, mk key.MachinePublic, req *tailcfg.RegisterRequest) (
	res *tailcfg.RegisterResponse, err error) {
	now := s.Clock.Now()
	var authKey string
	if req.Auth != nil {
		authKey = req.Auth.AuthKey
	}
	kind := registrationDevice
	switch {
	case !req.Expiry.IsZero() && !req.Expiry.After(now):
		kind = registrationLogout
	case authKey == "":
		kind = registrationResume
	case strings.HasPrefix(authKey, ProviderKeyPrefix):
		kind = registrationProvider
	}
	defer func() { countRegistration(kind, err) }()
	if req.Version < s.MinCapabilityVersion {
		return nil, refusef("this Tailscale client is too old: capability version %d, minimum %d; upgrade Tailscale",
			req.Version, s.MinCapabilityVersion)
	}
	switch kind {
	case registrationLogout:
		return s.logout(ctx, mk, req.NodeKey)
	case registrationResume:
		return s.reauthenticate(ctx, mk, req.NodeKey, now)
	case registrationProvider:
		return s.registerProvider(ctx, mk, req.NodeKey, strings.TrimPrefix(authKey, ProviderKeyPrefix))
	default:
		return s.registerDevice(ctx, mk, req.NodeKey, authKey, now)
	}
}

// registered is the response to a successful registration with t.
func registered(t *galacticv1alpha1.Tailnet) *tailcfg.RegisterResponse {
	return &tailcfg.RegisterResponse{
		User:              tailcfg.User{ID: userID(t), DisplayName: t.Name},
		Login:             tailcfg.Login{ID: tailcfg.LoginID(userID(t)), LoginName: t.Name, DisplayName: t.Name},
		MachineAuthorized: true,
	}
}

// reauthenticate answers a registered node that presents no auth key, as a
// client does after it restarts.
func (s *Server) reauthenticate(ctx context.Context, mk key.MachinePublic, nk key.NodePublic, now time.Time) (
	*tailcfg.RegisterResponse, error) {
	n, err := s.resolve(ctx, nk, mk)
	if errors.Is(err, errUnknownNode) {
		return nil, refusef("an auth key is required to register")
	}
	if err != nil {
		return nil, err
	}
	if n.device != nil && !now.Before(n.device.Spec.ExpiresAt.Time) {
		return nil, refusef("the registration expired; register again with an auth key")
	}
	return registered(n.tailnet), nil
}

// registerDevice registers a device with the tailnet authKey belongs to,
// or renews the registration of a device already in it. Every refusal the
// request itself causes comes before an address is allocated, and a new
// device's key is spent only after the device exists.
func (s *Server) registerDevice(ctx context.Context, mk key.MachinePublic, nk key.NodePublic, authKey string,
	now time.Time) (*tailcfg.RegisterResponse, error) {
	ak, t, err := s.authKey(ctx, authKey, now)
	if err != nil {
		return nil, err
	}
	existing, err := s.existingDevice(ctx, t, mk, nk)
	if err != nil {
		return nil, err
	}
	if !ak.Spec.Reusable && ak.Status.UsedAt != nil {
		// A client that lost the response to its registration retries with
		// the key it spent. Answer that replay; refuse anything else.
		if existing != nil && existing.Annotations[AuthKeyAnnotation] == ak.Name &&
			now.Sub(existing.CreationTimestamp.Time) <= recentWindow {
			s.remember(nk, recentNode{device: client.ObjectKeyFromObject(existing)})
			return registered(t), nil
		}
		return nil, refusef("the auth key was already used")
	}
	expiresAt := metav1.NewTime(now.Add(deviceKeyExpiry(t)))
	if existing == nil {
		return s.createDevice(ctx, ak, t, mk, nk, expiresAt, now)
	}
	if err := s.spendKey(ctx, ak, now); err != nil {
		return nil, err
	}
	patch := client.MergeFrom(existing.DeepCopy())
	existing.Spec.ExpiresAt = expiresAt
	if err := s.Direct.Patch(ctx, existing, patch); err != nil {
		return nil, err
	}
	s.Log.Info("device registration renewed", "tailnet", t.Namespace+"/"+t.Name, "device", existing.Name,
		"expiresAt", expiresAt.Time)
	s.remember(nk, recentNode{device: client.ObjectKeyFromObject(existing)})
	s.Kick()
	return registered(t), nil
}

// existingDevice returns nk's device in t, or nil if it has none. It refuses
// a node key registered with another tailnet, by another machine, or as a
// provider node.
func (s *Server) existingDevice(ctx context.Context, t *galacticv1alpha1.Tailnet, mk key.MachinePublic,
	nk key.NodePublic) (*galacticv1alpha1.TailnetDevice, error) {
	existing, err := s.deviceByNodeKey(ctx, nk)
	if err != nil {
		return nil, err
	}
	if existing != nil && existing.Spec.TailnetRef.UID != string(t.UID) {
		return nil, refusef("this node key is registered with another tailnet")
	}
	if _, inst, err := s.providerNodeUse(ctx, nk); err != nil {
		return nil, err
	} else if inst != "" {
		return nil, refusef("this node key is registered as a provider node")
	}
	if existing == nil {
		// The cache may not hold a device created moments ago; its name is
		// deterministic, so a direct read finds it.
		d := &galacticv1alpha1.TailnetDevice{}
		err := s.Direct.Get(ctx, client.ObjectKey{Namespace: t.Namespace, Name: DeviceName(t.UID, nk)}, d)
		switch {
		case err == nil:
			existing = d
		case !apierrors.IsNotFound(err):
			return nil, err
		}
	}
	if existing != nil && existing.Annotations[MachineKeyAnnotation] != machineText(mk) {
		return nil, refusef("this node key was registered by another machine")
	}
	return existing, nil
}

// createDevice allocates an address in t and creates nk's device. The key
// is spent only once the device exists, so a failure before that leaves it
// usable; a device whose key another registration spent first is removed.
func (s *Server) createDevice(ctx context.Context, ak *galacticv1alpha1.TailnetAuthKey,
	t *galacticv1alpha1.Tailnet, mk key.MachinePublic, nk key.NodePublic, expiresAt metav1.Time,
	now time.Time) (*tailcfg.RegisterResponse, error) {
	// Refuse an exhausted tailnet or a bad shard before allocating.
	next, err := tailnet.Next(t)
	if errors.Is(err, tailnet.ErrExhausted) {
		return nil, refusef("tailnet %s/%s has no device addresses left", t.Namespace, t.Name)
	}
	if err != nil {
		return nil, err
	}
	if err := checkShard(t, next); err != nil {
		return nil, err
	}
	a, err := tailnet.Allocate(ctx, s.Direct, client.ObjectKeyFromObject(t))
	if errors.Is(err, tailnet.ErrExhausted) {
		return nil, refusef("tailnet %s/%s has no device addresses left", t.Namespace, t.Name)
	}
	if err != nil {
		return nil, err
	}
	if err := checkShard(t, a); err != nil {
		return nil, err
	}
	d := &galacticv1alpha1.TailnetDevice{
		ObjectMeta: metav1.ObjectMeta{
			Name:            DeviceName(t.UID, nk),
			Namespace:       t.Namespace,
			OwnerReferences: []metav1.OwnerReference{tailnet.OwnerReference(t)},
			Annotations:     map[string]string{MachineKeyAnnotation: machineText(mk), AuthKeyAnnotation: ak.Name},
		},
		Spec: galacticv1alpha1.TailnetDeviceSpec{
			TailnetRef:          tailnet.Reference(t),
			NodeKey:             nk.String(),
			Shard:               a.Shard.String(),
			Address:             a.Address.String(),
			AllowedDestinations: slices.Clone(t.Spec.Destinations),
			Enabled:             true,
			ExpiresAt:           expiresAt,
		},
	}
	if err := s.Direct.Create(ctx, d); err != nil {
		if apierrors.IsAlreadyExists(err) {
			return nil, refusef("this node is already registering; retry")
		}
		return nil, err
	}
	if err := s.spendKey(ctx, ak, now); err != nil {
		derr := s.Direct.Delete(ctx, d, client.Preconditions{UID: &d.UID})
		if derr != nil && !apierrors.IsNotFound(derr) {
			s.Log.Error("remove device after a refused key", "device", d.Name, "error", derr)
		}
		return nil, err
	}
	s.Log.Info("device registered", "tailnet", t.Namespace+"/"+t.Name, "device", d.Name,
		"address", d.Spec.Address, "shard", d.Spec.Shard, "expiresAt", expiresAt.Time)
	s.remember(nk, recentNode{device: client.ObjectKeyFromObject(d)})
	s.Kick()
	return registered(t), nil
}

// checkShard refuses an assignment outside t's shards.
func checkShard(t *galacticv1alpha1.Tailnet, a tailnet.Assignment) error {
	shards, err := tailnet.ShardPrefixes(t)
	if err != nil {
		return err
	}
	if !slices.Contains(shards, a.Shard) {
		return refusef("address %s is outside the tailnet's shards", a.Address)
	}
	return nil
}

// authKey returns the unexpired TailnetAuthKey whose digest matches
// authKey, and its tailnet. The caller refuses a spent single-use key.
func (s *Server) authKey(ctx context.Context, authKey string, now time.Time) (
	*galacticv1alpha1.TailnetAuthKey, *galacticv1alpha1.Tailnet, error) {
	var keys galacticv1alpha1.TailnetAuthKeyList
	if err := s.Cache.List(ctx, &keys, client.MatchingFields{indexKeyDigest: KeyDigest(authKey)}); err != nil {
		return nil, nil, err
	}
	if len(keys.Items) != 1 {
		return nil, nil, refusef("invalid auth key")
	}
	ak := &galacticv1alpha1.TailnetAuthKey{}
	if err := s.Direct.Get(ctx, client.ObjectKeyFromObject(&keys.Items[0]), ak); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil, refusef("invalid auth key")
		}
		return nil, nil, err
	}
	if !now.Before(ak.Spec.ExpiresAt.Time) {
		return nil, nil, refusef("the auth key expired")
	}
	t := &galacticv1alpha1.Tailnet{}
	if err := s.Direct.Get(ctx, client.ObjectKey{Namespace: ak.Namespace, Name: ak.Spec.TailnetRef.Name}, t); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil, refusef("the auth key's tailnet does not exist")
		}
		return nil, nil, err
	}
	if err := tailnet.CheckReference(t, ak.Spec.TailnetRef); err != nil {
		return nil, nil, refusef("the auth key belongs to a deleted tailnet")
	}
	return ak, t, nil
}

// spendKey records the key's first use. A single-use key is spent under a
// resourceVersion precondition, so two registrations cannot both use it.
func (s *Server) spendKey(ctx context.Context, ak *galacticv1alpha1.TailnetAuthKey, now time.Time) error {
	if ak.Status.UsedAt != nil {
		return nil
	}
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if ak.Status.UsedAt != nil {
			if ak.Spec.Reusable {
				return nil
			}
			return refusef("the auth key was already used")
		}
		ak.Status.UsedAt = &metav1.Time{Time: now}
		err := s.Direct.Status().Update(ctx, ak)
		if apierrors.IsConflict(err) {
			if gerr := s.Direct.Get(ctx, client.ObjectKeyFromObject(ak), ak); gerr != nil {
				return gerr
			}
		}
		return err
	})
	if apierrors.IsNotFound(err) {
		return refusef("invalid auth key")
	}
	return err
}

// providerNodeUse returns the service and instance whose provider node uses
// nk, if any. A client's node key is public to its peers and the client
// does not prove it holds it, so no other node may register with the key a
// provider node holds.
func (s *Server) providerNodeUse(ctx context.Context, nk key.NodePublic) (client.ObjectKey, string, error) {
	var services galacticv1alpha1.EdgeServiceList
	if err := s.Cache.List(ctx, &services, client.MatchingFields{indexServiceNodeKey: nk.String()}); err != nil {
		return client.ObjectKey{}, "", err
	}
	for i := range services.Items {
		for inst, pn := range providerNodes(&services.Items[i]) {
			if pn.NodeKey == nk {
				return client.ObjectKeyFromObject(&services.Items[i]), inst, nil
			}
		}
	}
	s.recentMu.Lock()
	defer s.recentMu.Unlock()
	if r, ok := s.recent[nk]; ok && r.instance != "" && s.Clock.Now().Sub(r.at) <= recentWindow {
		return r.service, r.instance, nil
	}
	return client.ObjectKey{}, "", nil
}

// deviceByNodeKey returns the device registered with nk, or nil.
func (s *Server) deviceByNodeKey(ctx context.Context, nk key.NodePublic) (*galacticv1alpha1.TailnetDevice, error) {
	var devices galacticv1alpha1.TailnetDeviceList
	if err := s.Cache.List(ctx, &devices, client.MatchingFields{indexDeviceNodeKey: nk.String()}); err != nil {
		return nil, err
	}
	switch len(devices.Items) {
	case 0:
		return nil, nil
	case 1:
		return &devices.Items[0], nil
	default:
		return nil, refusef("this node key is registered in more than one tailnet")
	}
}

// registerProvider registers a provider pod's node in one tailnet. cred is
// <namespace>/<tailnet>:<token>, the token a projected ServiceAccount token
// of the provider's ServiceAccount, bound to the pod.
func (s *Server) registerProvider(ctx context.Context, mk key.MachinePublic, nk key.NodePublic, cred string) (
	*tailcfg.RegisterResponse, error) {
	ref, token, ok := strings.Cut(cred, ":")
	ns, name, ok2 := strings.Cut(ref, "/")
	if !ok || !ok2 || ns == "" || name == "" || token == "" {
		return nil, refusef("a provider auth key is provider:<namespace>/<tailnet>:<token>")
	}
	ui, err := s.Reviewer.Review(ctx, token)
	if err != nil {
		return nil, err
	}
	id, err := admission.IdentityFromUserInfo(ui)
	if err != nil {
		return nil, refusef("%v", err)
	}
	if id.ServiceAccount != s.ProviderServiceAccount {
		return nil, refusef("token is for ServiceAccount %s, not the provider's", id.ServiceAccount)
	}
	inst := provider.InstanceName(id.PodUID)
	if err := s.checkInstance(ctx, s.Direct, inst, id.PodUID); err != nil {
		return nil, err
	}
	if d, err := s.deviceByNodeKey(ctx, nk); err != nil {
		return nil, err
	} else if d != nil {
		return nil, refusef("this node key is registered as a device")
	}
	if svc, other, err := s.providerNodeUse(ctx, nk); err != nil {
		return nil, err
	} else if other != "" && (other != inst || svc != (client.ObjectKey{Namespace: ns, Name: name})) {
		return nil, refusef("this node key is registered as another provider node")
	}
	val, err := json.Marshal(providerNode{NodeKey: nk, MachineKey: mk})
	if err != nil {
		return nil, err
	}
	var t *galacticv1alpha1.Tailnet
	err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		svc := &galacticv1alpha1.EdgeService{}
		if err := s.Direct.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, svc); err != nil {
			if apierrors.IsNotFound(err) {
				return refusef("tailnet %s/%s has no EdgeService", ns, name)
			}
			return err
		}
		if t, err = s.serviceTailnet(ctx, s.Direct, svc); err != nil {
			return err
		}
		patch := client.MergeFromWithOptions(svc.DeepCopy(), client.MergeFromWithOptimisticLock{})
		if svc.Annotations == nil {
			svc.Annotations = map[string]string{}
		}
		// Drop the nodes of instances that are gone, so the annotations
		// do not grow with every provider pod ever run.
		for other := range providerNodes(svc) {
			if other == inst {
				continue
			}
			var ei galacticv1alpha1.EdgeInstance
			err := s.Direct.Get(ctx, client.ObjectKey{Namespace: s.ProviderNamespace, Name: other}, &ei)
			if apierrors.IsNotFound(err) {
				delete(svc.Annotations, providerNodeAnnotation(other))
			} else if err != nil {
				return err
			}
		}
		svc.Annotations[providerNodeAnnotation(inst)] = string(val)
		return s.Direct.Patch(ctx, svc, patch)
	})
	if err != nil {
		return nil, err
	}
	s.Log.Info("provider node registered", "tailnet", ns+"/"+name, "instance", inst, "nodeKey", nk.ShortString())
	s.remember(nk, recentNode{service: client.ObjectKey{Namespace: ns, Name: name}, instance: inst})
	s.Kick()
	return registered(t), nil
}

// logout removes a node at its own request: a device's TailnetDevice, whose
// address is never issued again, or a provider instance's node.
func (s *Server) logout(ctx context.Context, mk key.MachinePublic, nk key.NodePublic) (
	*tailcfg.RegisterResponse, error) {
	n, err := s.resolve(ctx, nk, mk)
	if errors.Is(err, errUnknownNode) {
		return &tailcfg.RegisterResponse{}, nil
	}
	if err != nil {
		return nil, err
	}
	if n.device != nil {
		err := s.Direct.Delete(ctx, n.device, client.Preconditions{UID: &n.device.UID})
		if client.IgnoreNotFound(err) != nil {
			return nil, err
		}
		s.Log.Info("device logged out", "tailnet", n.tailnet.Namespace+"/"+n.tailnet.Name, "device", n.device.Name)
	} else {
		err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			svc := &galacticv1alpha1.EdgeService{}
			if err := s.Direct.Get(ctx, client.ObjectKeyFromObject(n.tailnet), svc); err != nil {
				return client.IgnoreNotFound(err)
			}
			if pn, ok := providerNodes(svc)[n.instance]; !ok || pn.NodeKey != nk {
				return nil
			}
			patch := client.MergeFromWithOptions(svc.DeepCopy(), client.MergeFromWithOptimisticLock{})
			delete(svc.Annotations, providerNodeAnnotation(n.instance))
			return s.Direct.Patch(ctx, svc, patch)
		})
		if err != nil {
			return nil, err
		}
		s.Log.Info("provider node logged out", "tailnet", n.tailnet.Namespace+"/"+n.tailnet.Name,
			"instance", n.instance)
	}
	s.Kick()
	return &tailcfg.RegisterResponse{}, nil
}

// deviceKeyExpiry is how long a registration with t lasts.
func deviceKeyExpiry(t *galacticv1alpha1.Tailnet) time.Duration {
	if t.Spec.DeviceKeyExpiry != nil && t.Spec.DeviceKeyExpiry.Duration > 0 {
		return t.Spec.DeviceKeyExpiry.Duration
	}
	return DefaultDeviceKeyExpiry
}

// machineText is mk's text form, as MachineKeyAnnotation holds it.
func machineText(mk key.MachinePublic) string {
	b, _ := mk.MarshalText()
	return string(b)
}
