// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/provider"
	"go.datum.net/galactic/internal/edge/tailnet"
)

const (
	// DefaultAudience is the audience provider pod tokens are issued for.
	DefaultAudience = "tailnet-control"

	// ProviderKeyPrefix starts the auth key a provider pod registers with:
	// provider:<namespace>/<tailnet>:<token>.
	ProviderKeyPrefix = "provider:"

	// MachineKeyAnnotation on a TailnetDevice is the machine key that
	// registered it. Only that machine may poll for the device.
	MachineKeyAnnotation = "tailnet.galactic.datumapis.com/machine-key"

	// AuthKeyAnnotation on a TailnetDevice names the TailnetAuthKey that
	// created it, so a client retrying a registration whose response it lost
	// is not refused for a single-use key its first attempt spent.
	AuthKeyAnnotation = "tailnet.galactic.datumapis.com/auth-key"

	// providerNodeAnnotationPrefix starts the annotation on a tailnet's
	// EdgeService that holds one provider instance's node keys. The rest of
	// the key is the instance name.
	providerNodeAnnotationPrefix = "tailnet.galactic.datumapis.com/node."

	// Index names, on the cache AddIndexes configures.
	indexKeyDigest      = "spec.digest"
	indexDeviceNodeKey  = "spec.nodeKey"
	indexDeviceTailnet  = "spec.tailnetRef.uid"
	indexServiceNodeKey = "tailnet.nodeKeys"
)

// TokenReviewer authenticates a provider pod's bearer token.
type TokenReviewer interface {
	Review(ctx context.Context, token string) (authenticationv1.UserInfo, error)
}

// KubeTokenReviewer reviews tokens with the API server's TokenReview, for
// Audience.
type KubeTokenReviewer struct {
	Client   client.Client
	Audience string
}

// Review implements TokenReviewer. A token not issued for Audience is
// refused.
func (k KubeTokenReviewer) Review(ctx context.Context, token string) (authenticationv1.UserInfo, error) {
	tr := &authenticationv1.TokenReview{Spec: authenticationv1.TokenReviewSpec{
		Token: token, Audiences: []string{k.Audience},
	}}
	if err := k.Client.Create(ctx, tr); err != nil {
		return authenticationv1.UserInfo{}, fmt.Errorf("token review: %w", err)
	}
	if !tr.Status.Authenticated || !slices.Contains(tr.Status.Audiences, k.Audience) {
		return authenticationv1.UserInfo{}, fmt.Errorf("%w: token not authenticated for audience %q",
			errRefused, k.Audience)
	}
	return tr.Status.User, nil
}

// errRefused marks a request the client is not allowed to make. Its message
// goes back to the client.
var errRefused = errors.New("refused")

func refusef(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errRefused}, args...)...)
}

// KeyDigest is the digest a TailnetAuthKey stores for key.
func KeyDigest(authKey string) string {
	sum := sha256.Sum256([]byte(authKey))
	return hex.EncodeToString(sum[:])
}

// DeviceName is the name of the TailnetDevice for node key nk in the
// tailnet with uid. A repeated registration of one node finds the same
// object.
func DeviceName(tailnetUID types.UID, nk key.NodePublic) string {
	sum := sha256.Sum256([]byte(string(tailnetUID) + "/" + nk.String()))
	return "td-" + hex.EncodeToString(sum[:16])
}

// providerNodeAnnotation is the EdgeService annotation holding instance's
// node keys.
func providerNodeAnnotation(instance string) string { return providerNodeAnnotationPrefix + instance }

// providerNode is what a tailnet's EdgeService records about the node one
// provider instance registered.
type providerNode struct {
	NodeKey    key.NodePublic    `json:"nodeKey"`
	MachineKey key.MachinePublic `json:"machineKey"`
}

// providerNodes returns the provider nodes recorded on svc, by instance.
func providerNodes(svc *galacticv1alpha1.EdgeService) map[string]providerNode {
	out := map[string]providerNode{}
	for k, v := range svc.Annotations {
		inst, ok := strings.CutPrefix(k, providerNodeAnnotationPrefix)
		if !ok {
			continue
		}
		var n providerNode
		if json.Unmarshal([]byte(v), &n) == nil && !n.NodeKey.IsZero() {
			out[inst] = n
		}
	}
	return out
}

// AddIndexes registers the cache indexes the server reads through.
func AddIndexes(ctx context.Context, idx client.FieldIndexer) error {
	if err := idx.IndexField(ctx, &galacticv1alpha1.TailnetAuthKey{}, indexKeyDigest,
		func(o client.Object) []string { return []string{o.(*galacticv1alpha1.TailnetAuthKey).Spec.Digest} }); err != nil {
		return err
	}
	if err := idx.IndexField(ctx, &galacticv1alpha1.TailnetDevice{}, indexDeviceNodeKey,
		func(o client.Object) []string { return []string{o.(*galacticv1alpha1.TailnetDevice).Spec.NodeKey} }); err != nil {
		return err
	}
	if err := idx.IndexField(ctx, &galacticv1alpha1.TailnetDevice{}, indexDeviceTailnet,
		func(o client.Object) []string {
			return []string{o.(*galacticv1alpha1.TailnetDevice).Spec.TailnetRef.UID}
		}); err != nil {
		return err
	}
	return idx.IndexField(ctx, &galacticv1alpha1.EdgeService{}, indexServiceNodeKey,
		func(o client.Object) []string {
			nodes := providerNodes(o.(*galacticv1alpha1.EdgeService))
			keys := make([]string, 0, len(nodes))
			for _, n := range nodes {
				keys = append(keys, n.NodeKey.String())
			}
			return keys
		})
}

// node is a registered node: a device, or a provider instance's node in
// one tailnet.
type node struct {
	key     key.NodePublic
	machine key.MachinePublic
	tailnet *galacticv1alpha1.Tailnet
	// device is set for a device node.
	device *galacticv1alpha1.TailnetDevice
	// instance is set for a provider node: its EdgeInstance's name.
	instance string
}

func (n *node) stableID() tailcfg.StableNodeID {
	if n.device != nil {
		return tailcfg.StableNodeID(n.device.Name)
	}
	return tailcfg.StableNodeID(n.instance + "." + string(n.tailnet.UID))
}

// nodeID derives a positive, stable node ID from a stable ID.
func nodeID(stable tailcfg.StableNodeID) tailcfg.NodeID {
	sum := sha256.Sum256([]byte(stable))
	id := int64(binary.BigEndian.Uint64(sum[:8]) & (1<<62 - 1))
	if id == 0 {
		id = 1
	}
	return tailcfg.NodeID(id)
}

// userID derives the one user a tailnet's nodes belong to.
func userID(t *galacticv1alpha1.Tailnet) tailcfg.UserID {
	return tailcfg.UserID(nodeID(tailcfg.StableNodeID("user/" + string(t.UID))))
}

// errUnknownNode is returned for a node key the server has not registered.
var errUnknownNode = errors.New("unknown node")

// resolve returns the registered node with key nk, which machine mk must
// have registered. It reads through the cache.
func (s *Server) resolve(ctx context.Context, nk key.NodePublic, mk key.MachinePublic) (*node, error) {
	var devices galacticv1alpha1.TailnetDeviceList
	if err := s.Cache.List(ctx, &devices, client.MatchingFields{indexDeviceNodeKey: nk.String()}); err != nil {
		return nil, err
	}
	switch len(devices.Items) {
	case 0:
	case 1:
		return s.resolveDevice(ctx, s.Cache, &devices.Items[0], nk, mk)
	default:
		return nil, refusef("node key is registered in more than one tailnet")
	}
	var services galacticv1alpha1.EdgeServiceList
	if err := s.Cache.List(ctx, &services, client.MatchingFields{indexServiceNodeKey: nk.String()}); err != nil {
		return nil, err
	}
	for i := range services.Items {
		svc := &services.Items[i]
		for inst, pn := range providerNodes(svc) {
			if pn.NodeKey == nk {
				return s.resolveProvider(ctx, s.Cache, svc, inst, pn, mk)
			}
		}
	}
	return s.resolveRecent(ctx, nk, mk)
}

// recentWindow is how long a registration is resolved from the API server
// directly, while the cache may not have seen it yet.
const recentWindow = time.Minute

// recentNode is where a node registered in the last recentWindow is
// recorded: its device, or its provider instance on a tailnet's service.
type recentNode struct {
	device   client.ObjectKey
	service  client.ObjectKey
	instance string
	at       time.Time
}

// remember records a registration, so the node's first map request
// resolves before the cache sees it.
func (s *Server) remember(nk key.NodePublic, r recentNode) {
	s.recentMu.Lock()
	defer s.recentMu.Unlock()
	now := s.Clock.Now()
	for k, v := range s.recent {
		if now.Sub(v.at) > recentWindow {
			delete(s.recent, k)
		}
	}
	r.at = now
	s.recent[nk] = r
}

// resolveRecent resolves a node registered in the last recentWindow with
// uncached reads.
func (s *Server) resolveRecent(ctx context.Context, nk key.NodePublic, mk key.MachinePublic) (*node, error) {
	s.recentMu.Lock()
	r, ok := s.recent[nk]
	s.recentMu.Unlock()
	if !ok || s.Clock.Now().Sub(r.at) > recentWindow {
		return nil, errUnknownNode
	}
	if r.instance == "" {
		var d galacticv1alpha1.TailnetDevice
		if err := s.Direct.Get(ctx, r.device, &d); err != nil {
			if apierrors.IsNotFound(err) {
				return nil, errUnknownNode
			}
			return nil, err
		}
		if d.Spec.NodeKey != nk.String() {
			return nil, errUnknownNode
		}
		return s.resolveDevice(ctx, s.Direct, &d, nk, mk)
	}
	var svc galacticv1alpha1.EdgeService
	if err := s.Direct.Get(ctx, r.service, &svc); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, errUnknownNode
		}
		return nil, err
	}
	pn, ok := providerNodes(&svc)[r.instance]
	if !ok || pn.NodeKey != nk {
		return nil, errUnknownNode
	}
	return s.resolveProvider(ctx, s.Direct, &svc, r.instance, pn, mk)
}

func (s *Server) resolveDevice(ctx context.Context, rd client.Reader, d *galacticv1alpha1.TailnetDevice,
	nk key.NodePublic, mk key.MachinePublic) (*node, error) {
	var want key.MachinePublic
	if err := want.UnmarshalText([]byte(d.Annotations[MachineKeyAnnotation])); err != nil || want != mk {
		return nil, refusef("node key was registered by another machine")
	}
	t, err := s.tailnet(ctx, rd, d.Namespace, d.Spec.TailnetRef)
	if err != nil {
		return nil, err
	}
	return &node{key: nk, machine: mk, tailnet: t, device: d}, nil
}

func (s *Server) resolveProvider(ctx context.Context, rd client.Reader, svc *galacticv1alpha1.EdgeService,
	inst string, pn providerNode, mk key.MachinePublic) (*node, error) {
	if pn.MachineKey != mk {
		return nil, refusef("node key was registered by another machine")
	}
	t, err := s.serviceTailnet(ctx, rd, svc)
	if err != nil {
		return nil, err
	}
	if err := s.checkInstance(ctx, rd, inst, ""); err != nil {
		return nil, err
	}
	return &node{key: pn.NodeKey, machine: mk, tailnet: t, instance: inst}, nil
}

// tailnet returns the Tailnet ref names in namespace, refusing a reference
// to another Tailnet object of the same name.
func (s *Server) tailnet(ctx context.Context, rd client.Reader, namespace string,
	ref galacticv1alpha1.TailnetReference) (*galacticv1alpha1.Tailnet, error) {
	var t galacticv1alpha1.Tailnet
	if err := rd.Get(ctx, client.ObjectKey{Namespace: namespace, Name: ref.Name}, &t); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, refusef("tailnet %s/%s does not exist", namespace, ref.Name)
		}
		return nil, err
	}
	if err := tailnet.CheckReference(&t, ref); err != nil {
		return nil, fmt.Errorf("%w: %w", errRefused, err)
	}
	return &t, nil
}

// serviceTailnet returns the Tailnet controlling svc.
func (s *Server) serviceTailnet(ctx context.Context, r client.Reader, svc *galacticv1alpha1.EdgeService) (
	*galacticv1alpha1.Tailnet, error) {
	var t galacticv1alpha1.Tailnet
	if err := r.Get(ctx, client.ObjectKeyFromObject(svc), &t); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, refusef("tailnet %s/%s does not exist", svc.Namespace, svc.Name)
		}
		return nil, err
	}
	if !metav1.IsControlledBy(svc, &t) {
		return nil, refusef("EdgeService %s/%s is not the tailnet's", svc.Namespace, svc.Name)
	}
	return &t, nil
}

// checkInstance refuses an EdgeInstance that does not exist, belongs to
// another provider, or, when podUID is set, to another pod.
func (s *Server) checkInstance(ctx context.Context, r client.Reader, name, podUID string) error {
	var inst galacticv1alpha1.EdgeInstance
	if err := r.Get(ctx, client.ObjectKey{Namespace: s.ProviderNamespace, Name: name}, &inst); err != nil {
		if apierrors.IsNotFound(err) {
			return refusef("EdgeInstance %s/%s does not exist", s.ProviderNamespace, name)
		}
		return err
	}
	if inst.Spec.ProviderRef.Name != s.Provider || name != provider.InstanceName(inst.Spec.PodUID) ||
		(podUID != "" && inst.Spec.PodUID != podUID) {
		return refusef("EdgeInstance %s/%s is not this provider pod's", s.ProviderNamespace, name)
	}
	return nil
}
