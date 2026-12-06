// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package external

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"reflect"
	"slices"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

const (
	// Kind is the ExternalTailnet resource's kind.
	Kind = "ExternalTailnet"

	// Finalizer holds an ExternalTailnet until the reconciler has deleted
	// its EdgeService and its key copy. The copy is in the provider's
	// namespace, where an owner reference to the ExternalTailnet cannot
	// reach, so garbage collection does not remove it.
	Finalizer = "tailnet.galactic.datumapis.com/external-tailnet"

	// LabelUID marks a key copy with the UID of the ExternalTailnet it was
	// copied for. A provider instance registers with a copy only when its
	// EdgeService's controlling owner has this UID.
	LabelUID = "tailnet.galactic.datumapis.com/external-tailnet-uid"

	// AnnotationSource is the namespace/name of the ExternalTailnet a key
	// copy was made for.
	AnnotationSource = "tailnet.galactic.datumapis.com/external-tailnet"

	// KeyCopyDataKey is the data key of a key copy that holds the auth key.
	KeyCopyDataKey = "authkey"

	// servicePrefix and keyCopyPrefix start the derived names.
	servicePrefix = "et-"
	keyCopyPrefix = "etk-"

	// maxNameLength is the longest object name the API accepts.
	maxNameLength = 253

	// poolBits is the size of the client pool: one /120, 256 addresses.
	poolBits = 120

	// maxPoolCandidates bounds the /120s ChoosePool tries, from the top of
	// the network down.
	maxPoolCandidates = 1 << 16
)

// Capabilities are the capabilities an ExternalTailnet's EdgeService
// grants: packet attachments for the provider instances, and the route for
// the tailnet prefix.
var Capabilities = []string{"PacketAccess", "PrefixReachability"}

// TailnetPrefix is the prefix every ExternalTailnet's EdgeService grants:
// the IPv6 prefix of Tailscale's service, routed into the gVPC unchanged.
var TailnetPrefix = netip.MustParsePrefix(galacticv1alpha1.TailscaleTailnetPrefix)

// ServiceName is the name of the EdgeService of the ExternalTailnet named
// name. A name too long for the prefix is replaced by its digest.
func ServiceName(name string) string {
	if len(servicePrefix)+len(name) <= maxNameLength {
		return servicePrefix + name
	}
	sum := sha256.Sum256([]byte(name))
	return servicePrefix + hex.EncodeToString(sum[:20])
}

// KeyCopyName is the name of the key copy of the ExternalTailnet with uid,
// in the provider's namespace.
func KeyCopyName(uid types.UID) string { return keyCopyPrefix + string(uid) }

// OwnerReference makes et the controlling owner of its EdgeService.
func OwnerReference(et *galacticv1alpha1.ExternalTailnet) metav1.OwnerReference {
	yes := true
	return metav1.OwnerReference{
		APIVersion:         galacticv1alpha1.GroupVersion.String(),
		Kind:               Kind,
		Name:               et.Name,
		UID:                et.UID,
		Controller:         &yes,
		BlockOwnerDeletion: &yes,
	}
}

// Refusal is why the reconciler does not serve an ExternalTailnet. It is
// reported on the Ready condition.
type Refusal struct {
	Reason  string
	Message string
}

func refuse(reason, format string, args ...any) *Refusal {
	return &Refusal{Reason: reason, Message: fmt.Sprintf(format, args...)}
}

// IPv6Networks returns the vpc's IPv6 networks, masked, in spec order.
func IPv6Networks(vpc *cloudv1alpha1.VPC) []netip.Prefix {
	var out []netip.Prefix
	for _, n := range vpc.Spec.Networks {
		p, err := netip.ParsePrefix(string(n))
		if err == nil && p.Addr().Is6() && !p.Addr().Is4In6() {
			out = append(out, p.Masked())
		}
	}
	return out
}

// CheckPrefixes refuses an ExternalTailnet that advertises a prefix outside
// every one of networks, the gVPC's IPv6 networks.
func CheckPrefixes(et *galacticv1alpha1.ExternalTailnet, networks []netip.Prefix) *Refusal {
	for _, s := range et.Spec.AdvertisedPrefixes {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return refuse(galacticv1alpha1.ExternalTailnetReasonPrefixOutsideVPC,
				"advertised prefix %q is not a CIDR", s)
		}
		if !slices.ContainsFunc(networks, func(n netip.Prefix) bool { return contains(n, p) }) {
			return refuse(galacticv1alpha1.ExternalTailnetReasonPrefixOutsideVPC,
				"advertised prefix %s is not inside a network of VPC %s", p, et.Spec.VPCRef.Name)
		}
	}
	return nil
}

// contains reports whether outer contains all of inner.
func contains(outer, inner netip.Prefix) bool {
	return outer.Bits() <= inner.Bits() && outer.Contains(inner.Addr())
}

// ChoosePool returns the highest /120 of network that overlaps none of
// taken, or false if none of the top maxPoolCandidates is free.
func ChoosePool(network netip.Prefix, taken []netip.Prefix) (netip.Prefix, bool) {
	network = network.Masked()
	if !network.Addr().Is6() || network.Bits() > poolBits {
		return netip.Prefix{}, false
	}
	b := network.Addr().As16()
	hi, lo := binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])
	// Set every host bit, then clear the pool's own 8: the last /120.
	hostBits := 128 - network.Bits()
	hi, lo = setLowBits(hi, lo, hostBits)
	lo &^= 1<<(128-poolBits) - 1
	candidates := uint64(maxPoolCandidates)
	if span := hostBits - (128 - poolBits); span < 16 {
		candidates = 1 << span
	}
	for range candidates {
		binary.BigEndian.PutUint64(b[:8], hi)
		binary.BigEndian.PutUint64(b[8:], lo)
		pool := netip.PrefixFrom(netip.AddrFrom16(b), poolBits)
		if !slices.ContainsFunc(taken, pool.Overlaps) {
			return pool, true
		}
		// The scan starts with every low bit set and takes at most
		// maxPoolCandidates steps, so it never borrows from hi.
		lo -= 1 << (128 - poolBits)
	}
	return netip.Prefix{}, false
}

// setLowBits sets the low n bits of the 128-bit value hi:lo.
func setLowBits(hi, lo uint64, n int) (uint64, uint64) {
	switch {
	case n >= 128:
		return ^uint64(0), ^uint64(0)
	case n >= 64:
		return hi | (1<<(n-64) - 1), ^uint64(0)
	default:
		return hi, lo | (1<<n - 1)
	}
}

// DesiredEdgeService returns et's EdgeService: it grants provider the gVPC,
// PacketAccess and PrefixReachability on the tailnet prefix, pool as the
// client pool, and et's traffic policy. et is its controlling owner.
func DesiredEdgeService(et *galacticv1alpha1.ExternalTailnet, provider string,
	pool netip.Prefix) *galacticv1alpha1.EdgeService {
	return &galacticv1alpha1.EdgeService{
		ObjectMeta: metav1.ObjectMeta{
			Name:            ServiceName(et.Name),
			Namespace:       et.Namespace,
			OwnerReferences: []metav1.OwnerReference{OwnerReference(et)},
		},
		Spec: galacticv1alpha1.EdgeServiceSpec{
			ProviderRef:   galacticv1alpha1.EdgeProviderReference{Name: provider},
			VPCRef:        et.Spec.VPCRef,
			Capabilities:  slices.Clone(Capabilities),
			Prefixes:      []string{TailnetPrefix.String()},
			ClientPool:    pool.String(),
			TrafficPolicy: et.Spec.TrafficPolicy.DeepCopy(),
		},
	}
}

// UpdateEdgeService copies the traffic policy of desired onto existing, and
// its client pool when existing has none, and reports whether anything
// changed. The API fixes the provider, VPC and capabilities, and a pool
// once set; the grant never changes.
func UpdateEdgeService(existing, desired *galacticv1alpha1.EdgeService) bool {
	changed := false
	if existing.Spec.ClientPool == "" && desired.Spec.ClientPool != "" {
		existing.Spec.ClientPool = desired.Spec.ClientPool
		changed = true
	}
	if !reflect.DeepEqual(existing.Spec.TrafficPolicy, desired.Spec.TrafficPolicy) {
		existing.Spec.TrafficPolicy = desired.Spec.TrafficPolicy.DeepCopy()
		changed = true
	}
	return changed
}

// DesiredKeyCopy returns the copy of et's auth key in namespace, holding
// key under KeyCopyDataKey.
func DesiredKeyCopy(et *galacticv1alpha1.ExternalTailnet, namespace string, key []byte) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:        KeyCopyName(et.UID),
			Namespace:   namespace,
			Labels:      map[string]string{LabelUID: string(et.UID)},
			Annotations: map[string]string{AnnotationSource: et.Namespace + "/" + et.Name},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{KeyCopyDataKey: slices.Clone(key)},
	}
}

// UpdateKeyCopy makes existing hold what desired holds and reports whether
// anything changed.
func UpdateKeyCopy(existing, desired *corev1.Secret) bool {
	changed := false
	for _, m := range []struct{ have, want *map[string]string }{
		{&existing.Labels, &desired.Labels}, {&existing.Annotations, &desired.Annotations},
	} {
		for k, v := range *m.want {
			if (*m.have)[k] != v {
				if *m.have == nil {
					*m.have = map[string]string{}
				}
				(*m.have)[k] = v
				changed = true
			}
		}
	}
	if !reflect.DeepEqual(existing.Data, desired.Data) || existing.StringData != nil {
		existing.Data, existing.StringData = desired.Data, nil
		changed = true
	}
	return changed
}
