// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package tailnet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// SlotLabel marks a slot's EdgeService and EdgeListener with the slot's
// ordinal. tailnet-control writes and deletes only objects that carry it.
const SlotLabel = "tailnet.galactic.datumapis.com/slot"

// SlotCapabilities are the capabilities a slot's EdgeService grants on the
// provider's ingress gVPC: one listener attachment per provider pod.
var SlotCapabilities = []string{"PublicListener", "SocketAccess"}

// MaxSlots bounds the provider StatefulSet's slots.
const MaxSlots = 256

// slotPoolBits is the size of each slot's client pool: a /120, 256
// addresses, enough for a pod and the replacements that overlap its drain.
const slotPoolBits = 120

// SlotName is the name of slot's EdgeService and EdgeListener.
func SlotName(slot int) string { return "tailnet-slot-" + strconv.Itoa(slot) }

// SlotConfig is how tailnet-control exposes each provider slot: one UDP
// EdgeListener per slot on the shared addresses, at BasePort plus the slot,
// backed by an ingress EdgeService only that slot's pod attaches to.
type SlotConfig struct {
	// Provider is the EdgeProvider the slots serve.
	Provider string
	// Namespace holds the slots' EdgeServices and EdgeListeners: the
	// gateway namespace, which also holds the provider's ingress gVPC.
	Namespace string
	// Addresses are the listeners' public addresses, at most one IPv6 and
	// one IPv4.
	Addresses []netip.Addr
	// BasePort is slot 0's UDP port. Slot i serves on BasePort+i, both as
	// the public port and as the port its pod listens on.
	BasePort uint16
	// Slots is how many slots the provider StatefulSet runs.
	Slots int
	// HealthPort is the TCP port the gateway probes on each slot's pod.
	HealthPort uint16
	// TrafficPolicy binds the slots' EdgeServices to TrafficPolicies in
	// Namespace. Without one, the ingress gVPC's default denies all.
	TrafficPolicy *galacticv1alpha1.TrafficPolicyBindingSpec
}

// Enabled reports whether c exposes any slot.
func (c SlotConfig) Enabled() bool { return c.Slots > 0 }

// Validate reports whether c can be applied.
func (c SlotConfig) Validate() error {
	if !c.Enabled() {
		return nil
	}
	var v4, v6 int
	for _, a := range c.Addresses {
		switch {
		case !a.IsValid() || a.Zone() != "":
			return fmt.Errorf("slot address %q is not a plain IP address", a)
		case a.Is4() || a.Is4In6():
			v4++
		default:
			v6++
		}
	}
	switch {
	case c.Provider == "" || c.Namespace == "":
		return errors.New("slots need a provider and a namespace")
	case len(c.Addresses) == 0 || v4 > 1 || v6 > 1:
		return errors.New("slots need one or two addresses: at most one IPv6 and one IPv4")
	case c.Slots > MaxSlots:
		return fmt.Errorf("at most %d slots", MaxSlots)
	case c.BasePort == 0 || int(c.BasePort)+c.Slots-1 > 65535:
		return fmt.Errorf("base port %d leaves no room for %d slots", c.BasePort, c.Slots)
	case c.HealthPort == 0:
		return errors.New("slots need a health port: every listener port is UDP")
	}
	return nil
}

// Port is slot's UDP port: BasePort plus the slot. A slot beyond Slots, kept
// until its shards are released, keeps its port.
func (c SlotConfig) Port(slot int) uint16 { return uint16(int(c.BasePort) + slot) }

// Endpoints are the addresses and port a device reaches slot's pod at.
func (c SlotConfig) Endpoints(slot int) []netip.AddrPort {
	if !c.Enabled() || slot < 0 || int(c.BasePort)+slot > 65535 {
		return nil
	}
	out := make([]netip.AddrPort, 0, len(c.Addresses))
	for _, a := range c.Addresses {
		out = append(out, netip.AddrPortFrom(a.Unmap(), c.Port(slot)))
	}
	return out
}

// SlotPool returns slot's client pool: the slot-th /120 of the ingress
// gVPC's first IPv6 network, so no two slots' pools overlap.
func SlotPool(vpc *cloudv1alpha1.VPC, slot int) (netip.Prefix, error) {
	var network netip.Prefix
	for _, n := range vpc.Spec.Networks {
		p, err := netip.ParsePrefix(string(n))
		if err == nil && p.Addr().Is6() && !p.Addr().Is4In6() {
			network = p.Masked()
			break
		}
	}
	if !network.IsValid() {
		return netip.Prefix{}, fmt.Errorf("ingress gVPC %s/%s has no IPv6 network", vpc.Namespace, vpc.Name)
	}
	if slot < 0 || network.Bits() > slotPoolBits || (slot > 0 && bits.Len(uint(slot)) > slotPoolBits-network.Bits()) {
		return netip.Prefix{}, fmt.Errorf("ingress gVPC network %s has no /%d for slot %d", network, slotPoolBits,
			slot)
	}
	b := network.Addr().As16()
	// slot < MaxSlots fits in the 16 bits above the pool's 8.
	low := binary.BigEndian.Uint32(b[12:16]) | uint32(slot)<<(128-slotPoolBits)
	binary.BigEndian.PutUint32(b[12:16], low)
	return netip.PrefixFrom(netip.AddrFrom16(b), slotPoolBits), nil
}

// DesiredSlotService returns slot's EdgeService: SocketAccess and
// PublicListener for c.Provider on its ingress gVPC vpc, with the slot's own
// client pool.
func DesiredSlotService(c SlotConfig, slot int, vpc *cloudv1alpha1.VPC) (*galacticv1alpha1.EdgeService, error) {
	pool, err := SlotPool(vpc, slot)
	if err != nil {
		return nil, err
	}
	return &galacticv1alpha1.EdgeService{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: c.Namespace, Name: SlotName(slot),
			Labels: map[string]string{SlotLabel: strconv.Itoa(slot)},
		},
		Spec: galacticv1alpha1.EdgeServiceSpec{
			ProviderRef:   galacticv1alpha1.EdgeProviderReference{Name: c.Provider},
			VPCRef:        galacticv1alpha1.EdgeVPCReference{Name: vpc.Name, UID: string(vpc.UID)},
			Capabilities:  slices.Clone(SlotCapabilities),
			ClientPool:    pool.String(),
			TrafficPolicy: c.TrafficPolicy.DeepCopy(),
		},
	}, nil
}

// DesiredSlotListener returns slot's EdgeListener: one UDP port, BasePort
// plus the slot, on the shared addresses, backed by slot's EdgeService.
func DesiredSlotListener(c SlotConfig, slot int) *galacticv1alpha1.EdgeListener {
	addrs := make([]string, 0, len(c.Addresses))
	for _, a := range c.Addresses {
		addrs = append(addrs, a.Unmap().String())
	}
	slices.Sort(addrs)
	port, health := int32(c.Port(slot)), int32(c.HealthPort)
	return &galacticv1alpha1.EdgeListener{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: c.Namespace, Name: SlotName(slot),
			Labels: map[string]string{SlotLabel: strconv.Itoa(slot)},
		},
		Spec: galacticv1alpha1.EdgeListenerSpec{
			ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: c.Provider},
			ServiceRef:  galacticv1alpha1.EdgeListenerServiceReference{Namespace: c.Namespace, Name: SlotName(slot)},
			Addresses:   addrs,
			Ports: []galacticv1alpha1.EdgeListenerPort{{
				Protocol: galacticv1alpha1.EdgeListenerProtocolUDP, Port: port, BackendPort: port,
			}},
			HealthPort:      &health,
			SessionAffinity: galacticv1alpha1.EdgeListenerSessionAffinityClientIP,
			FailurePolicy:   galacticv1alpha1.EdgeListenerFailClosed,
		},
	}
}

// UpdateSlotService copies desired's traffic policy onto existing and
// reports whether it changed. Every other field is immutable or, for the
// pool, fixed once set; SlotServiceReplaced reports when they differ.
func UpdateSlotService(existing, desired *galacticv1alpha1.EdgeService) bool {
	if reflect.DeepEqual(existing.Spec.TrafficPolicy, desired.Spec.TrafficPolicy) {
		return false
	}
	existing.Spec.TrafficPolicy = desired.Spec.TrafficPolicy.DeepCopy()
	return true
}

// SlotServiceReplaced reports whether existing differs from desired in a
// field the API does not let change, so it has to be deleted and created
// again: the ingress gVPC was recreated, or the pool or capabilities moved.
func SlotServiceReplaced(existing, desired *galacticv1alpha1.EdgeService) bool {
	e, d := existing.Spec, desired.Spec
	caps := slices.Clone(e.Capabilities)
	slices.Sort(caps)
	return e.VPCRef.UID != d.VPCRef.UID || e.ClientPool != d.ClientPool || !slices.Equal(caps, d.Capabilities)
}

// UpdateSlotListener copies desired's mutable fields onto existing and
// reports whether anything changed.
func UpdateSlotListener(existing, desired *galacticv1alpha1.EdgeListener) bool {
	e, d := &existing.Spec, &desired.Spec
	changed := false
	addrs := slices.Clone(e.Addresses)
	slices.Sort(addrs)
	if !slices.Equal(addrs, d.Addresses) {
		e.Addresses = slices.Clone(d.Addresses)
		changed = true
	}
	if !slices.Equal(e.Ports, d.Ports) {
		e.Ports = slices.Clone(d.Ports)
		changed = true
	}
	if !reflect.DeepEqual(e.HealthPort, d.HealthPort) {
		h := *d.HealthPort
		e.HealthPort = &h
		changed = true
	}
	if e.SessionAffinity != d.SessionAffinity || e.FailurePolicy != d.FailurePolicy {
		e.SessionAffinity, e.FailurePolicy = d.SessionAffinity, d.FailurePolicy
		changed = true
	}
	return changed
}

// SlotOf returns the slot an object's SlotLabel names.
func SlotOf(obj metav1.Object) (int, bool) {
	v, ok := obj.GetLabels()[SlotLabel]
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 || strconv.Itoa(n) != v {
		return 0, false
	}
	return n, true
}

// SlotFromPodName returns the ordinal a StatefulSet pod's name ends with.
func SlotFromPodName(name string) (int, error) {
	i := strings.LastIndexByte(name, '-')
	n, err := strconv.Atoi(name[i+1:])
	if i < 0 || err != nil || n < 0 || strconv.Itoa(n) != name[i+1:] {
		return 0, fmt.Errorf("pod name %q does not end with a StatefulSet ordinal", name)
	}
	return n, nil
}
