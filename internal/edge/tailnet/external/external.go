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
	rbacv1 "k8s.io/api/rbac/v1"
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

	// KeyReaderName names the ClusterRole that reads auth keys and the
	// RoleBinding to it in each namespace that holds an ExternalTailnet.
	KeyReaderName = "tailnet-control-auth-key-reader"
	// RoleBindingPolicyName names the admission policy that holds
	// tailnet-control to that RoleBinding, bound to itself alone.
	RoleBindingPolicyName = "tailnet-control-rolebindings"

	controlNamespace      = "tailnet-system"
	controlServiceAccount = "tailnet-control"

	// servicePrefix, keyCopyPrefix and peerPrefix start the derived names.
	servicePrefix = "et-"
	keyCopyPrefix = "etk-"
	peerPrefix    = "etp-"

	// maxNameLength is the longest object name the API accepts.
	maxNameLength = 253

	// poolBits is the size of the client pool: one /120, 256 addresses.
	poolBits = 120

	// maxPoolCandidates bounds the prefixes ChooseFree tries, from the top
	// of the network down.
	maxPoolCandidates = 1 << 16

	// translatedBits is the size of a Translated link's gVPC prefix.
	translatedBits = galacticv1alpha1.ExternalTailnetTranslatedPrefixLength

	// MaxPeerIndex is the last index a Translated link issues a peer
	// address at: the /96 holds 2^32 addresses, and index 0, the prefix's
	// first address, is never issued.
	MaxPeerIndex = 1<<(128-translatedBits) - 1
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

// PeerName is the name of the ExternalTailnetPeer of the tailnet node
// nodeID in the ExternalTailnet with uid, in the provider's namespace. The
// node ID is digested, as the tailnet chooses its characters.
func PeerName(uid types.UID, nodeID string) string {
	sum := sha256.Sum256([]byte(nodeID))
	return peerPrefix + string(uid) + "-" + hex.EncodeToString(sum[:16])
}

// Translated reports whether et maps its peers into the gVPC.
func Translated(et *galacticv1alpha1.ExternalTailnet) bool {
	return et.Spec.AddressMode == galacticv1alpha1.ExternalTailnetTranslated
}

// RoutePrefix is the prefix et's EdgeService grants and its provider
// instances route into the gVPC: the tailnet prefix in Routed mode, the
// allocated /96 in Translated mode. It returns false for a Translated link
// whose /96 is not allocated yet.
func RoutePrefix(et *galacticv1alpha1.ExternalTailnet) (netip.Prefix, bool) {
	if !Translated(et) {
		return TailnetPrefix, true
	}
	p, err := netip.ParsePrefix(et.Status.TranslatedPrefix)
	if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() != translatedBits || p != p.Masked() {
		return netip.Prefix{}, false
	}
	return p, true
}

// PeerAddress is the address issued at index in the translated prefix p.
func PeerAddress(p netip.Prefix, index int64) netip.Addr {
	b := p.Masked().Addr().As16()
	binary.BigEndian.PutUint32(b[12:], uint32(index))
	return netip.AddrFrom16(b)
}

// CheckTailnetOverlap refuses a Translated link whose gVPC holds an address
// inside the tailnet prefix: a network or a workload subnet. A peer sends
// to every address in the tailnet prefix over the tailnet, so such a
// workload could not be reached.
func CheckTailnetOverlap(networks, subnets []netip.Prefix) *Refusal {
	for _, group := range []struct {
		what     string
		prefixes []netip.Prefix
	}{{"network", networks}, {"workload subnet", subnets}} {
		for _, p := range group.prefixes {
			if p.Overlaps(TailnetPrefix) {
				return refuse(galacticv1alpha1.ExternalTailnetReasonAddressOverlap,
					"gVPC %s %s overlaps the tailnet prefix %s", group.what, p, TailnetPrefix)
			}
		}
	}
	return nil
}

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
// taken, or false if there is none.
func ChoosePool(network netip.Prefix, taken []netip.Prefix) (netip.Prefix, bool) {
	return ChooseFree(network, taken, poolBits)
}

// ChooseTranslatedPrefix returns the highest /96 of network that overlaps
// none of taken, or false if there is none.
func ChooseTranslatedPrefix(network netip.Prefix, taken []netip.Prefix) (netip.Prefix, bool) {
	return ChooseFree(network, taken, translatedBits)
}

// ChooseFree returns the highest prefix of length bits in network that
// overlaps none of taken, or false if there is none. A candidate inside a
// taken prefix moves to the candidate just below that prefix, so a large
// taken range costs one step, not one per candidate it covers. It gives up
// after maxPoolCandidates steps. bits is at least 65, so a step fits in the
// low 64 bits.
func ChooseFree(network netip.Prefix, taken []netip.Prefix, bits int) (netip.Prefix, bool) {
	network = network.Masked()
	if !network.Addr().Is6() || network.Bits() > bits || bits <= 64 || bits > 128 {
		return netip.Prefix{}, false
	}
	step := uint64(1) << (128 - bits)
	first := toU128(network.Addr())
	// Set every host bit, then clear the candidate's own: the last one.
	cand := first.setLowBits(128 - network.Bits())
	cand.lo &^= step - 1
	for range maxPoolCandidates {
		pool := netip.PrefixFrom(cand.addr(), bits)
		i := slices.IndexFunc(taken, pool.Overlaps)
		if i < 0 {
			return pool, true
		}
		next := cand
		if t := taken[i].Masked(); t.Bits() <= bits {
			// t holds the candidate: skip below t's first candidate.
			next = toU128(t.Addr())
		}
		var ok bool
		if next, ok = next.sub(step); !ok || next.less(first) {
			return netip.Prefix{}, false
		}
		cand = next
	}
	return netip.Prefix{}, false
}

// u128 is an IPv6 address as a 128-bit number.
type u128 struct{ hi, lo uint64 }

func toU128(a netip.Addr) u128 {
	b := a.As16()
	return u128{hi: binary.BigEndian.Uint64(b[:8]), lo: binary.BigEndian.Uint64(b[8:])}
}

func (u u128) addr() netip.Addr {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], u.hi)
	binary.BigEndian.PutUint64(b[8:], u.lo)
	return netip.AddrFrom16(b)
}

// setLowBits returns u with its low n bits set.
func (u u128) setLowBits(n int) u128 {
	switch {
	case n >= 128:
		return u128{^uint64(0), ^uint64(0)}
	case n >= 64:
		return u128{u.hi | (1<<(n-64) - 1), ^uint64(0)}
	default:
		return u128{u.hi, u.lo | (1<<n - 1)}
	}
}

// sub returns u minus n, and false if that is below zero.
func (u u128) sub(n uint64) (u128, bool) {
	if u.lo >= n {
		return u128{u.hi, u.lo - n}, true
	}
	if u.hi == 0 {
		return u128{}, false
	}
	return u128{u.hi - 1, u.lo - n}, true
}

func (u u128) less(v u128) bool { return u.hi < v.hi || (u.hi == v.hi && u.lo < v.lo) }

// DesiredEdgeService returns et's EdgeService: it grants provider the gVPC,
// PacketAccess and PrefixReachability on grant (RoutePrefix), pool as the
// client pool, and et's traffic policy. et is its controlling owner.
func DesiredEdgeService(et *galacticv1alpha1.ExternalTailnet, provider string,
	pool, grant netip.Prefix) *galacticv1alpha1.EdgeService {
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
			Prefixes:      []string{grant.String()},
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

// DesiredKeyReaderBinding is the RoleBinding that lets tailnet-control read
// auth keys in namespace.
func DesiredKeyReaderBinding(namespace string) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: KeyReaderName},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: KeyReaderName},
		Subjects: []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: controlNamespace,
			Name: controlServiceAccount}},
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
