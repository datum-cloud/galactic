// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/crdnames"
	"go.datum.net/galactic/internal/edge/admission"
	"go.datum.net/galactic/internal/edge/attachment"
)

const (
	vip6 = "2001:db8:100::10"
	vip4 = "192.0.2.10"
)

var vipPool = []netip.Prefix{netip.MustParsePrefix("2001:db8:100::/48"), netip.MustParsePrefix("192.0.2.0/24")}

func TestParseVIPPrefixes(t *testing.T) {
	tests := []struct {
		name      string
		in        []string
		want      []netip.Prefix
		wantError bool
	}{
		{"NoPrefixes", nil, []netip.Prefix{}, false},
		{"BothFamilies", []string{"2001:db8:100::/48", " 192.0.2.0/24 ", ""}, vipPool, false},
		{"Masked", []string{"192.0.2.7/24"}, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, false},
		{"NotAPrefix", []string{"192.0.2.7"}, nil, true},
		{"Mapped", []string{"::ffff:192.0.2.0/120"}, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseVIPPrefixes(tt.in)
			if (err != nil) != tt.wantError {
				t.Fatalf("ParseVIPPrefixes(%q) error = %v, wantError = %v", tt.in, err, tt.wantError)
			}
			if !tt.wantError && !slices.Equal(got, tt.want) {
				t.Errorf("ParseVIPPrefixes(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestOutsidePool(t *testing.T) {
	tests := []struct {
		name      string
		addresses []string
		pool      []netip.Prefix
		want      string
		outside   bool
	}{
		{"Inside", []string{vip6, vip4}, vipPool, "", false},
		{"IPv6Outside", []string{"2001:db8:200::10", vip4}, vipPool, "2001:db8:200::10", true},
		{"IPv4Outside", []string{vip6, "198.51.100.10"}, vipPool, "198.51.100.10", true},
		{"FamilyMismatch", []string{vip4}, vipPool[:1], vip4, true},
		{"NoPool", []string{vip6}, nil, vip6, true},
		{"Unparsable", []string{"x"}, vipPool, "x", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, outside := outsidePool(tt.addresses, tt.pool)
			if got != tt.want || outside != tt.outside {
				t.Errorf("outsidePool(%q) = %q, %v; want %q, %v", tt.addresses, got, outside, tt.want, tt.outside)
			}
		})
	}
}

// listenerAt is a listener in the gateway namespace created at second sec.
func listenerAt(name string, sec int64, addresses ...string) galacticv1alpha1.EdgeListener {
	return galacticv1alpha1.EdgeListener{
		ObjectMeta: metav1.ObjectMeta{Namespace: gatewayNS, Name: name, UID: types.UID("uid-" + name),
			CreationTimestamp: metav1.Unix(sec, 0)},
		Spec: galacticv1alpha1.EdgeListenerSpec{
			Addresses: addresses,
			Ports: []galacticv1alpha1.EdgeListenerPort{
				{Protocol: galacticv1alpha1.EdgeListenerProtocolUDP, Port: 443, BackendPort: 8443},
				{Protocol: galacticv1alpha1.EdgeListenerProtocolTCP, Port: 443, BackendPort: 8443},
			},
		},
	}
}

// netService is a NetworkService serving vip on protocol and port.
func netService(namespace, name, vip string, protocol bgpv1alpha1.NetworkServiceProtocol, port int32,
) bgpv1alpha1.NetworkService {
	return bgpv1alpha1.NetworkService{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec: bgpv1alpha1.NetworkServiceSpec{VIPAddresses: []string{vip}, Protocol: protocol, Port: port,
			BackendPort: port},
	}
}

func TestClaimedBy(t *testing.T) {
	udp, tcp := bgpv1alpha1.NetworkServiceProtocolUDP, bgpv1alpha1.NetworkServiceProtocolTCP
	self := listenerAt("self", 100, vip6, vip4)
	withRef := func(s bgpv1alpha1.NetworkService, listener string) bgpv1alpha1.NetworkService {
		s.Spec.EdgeListenerRef = &bgpv1alpha1.NetworkServiceEdgeListenerReference{Name: listener}
		return s
	}
	gw := func(name, vip string, protocol bgpv1alpha1.NetworkServiceProtocol, port int32) bgpv1alpha1.NetworkService {
		return netService(gatewayNS, name, vip, protocol, port)
	}
	ranged := gw("range", vip6, udp, 0)
	ranged.Spec.PortRange = &bgpv1alpha1.PortRange{Start: 400, End: 500}
	deleting := listenerAt("old-deleting", 10, vip6)
	deleting.DeletionTimestamp = &metav1.Time{Time: time.Unix(200, 0)}
	refusedAt := func(name string, observed int64) galacticv1alpha1.EdgeListener {
		o := listenerAt(name, 20, vip6)
		o.Generation = 2
		o.Status.Conditions = []metav1.Condition{{Type: galacticv1alpha1.EdgeListenerAccepted,
			Status: metav1.ConditionFalse, Reason: galacticv1alpha1.EdgeListenerReasonProviderNotApproved,
			ObservedGeneration: observed}}
		return o
	}
	refused, stale := refusedAt("refused", 2), refusedAt("stale", 1)
	at := func(svc bgpv1alpha1.NetworkService, sec int64) bgpv1alpha1.NetworkService {
		svc.CreationTimestamp = metav1.Unix(sec, 0)
		return svc
	}
	newer := at(gw("newer", vip6, udp, 443), 101)
	sameAge := at(gw("same", vip6, udp, 443), 100)
	refusedBy := func(typ, reason string) bgpv1alpha1.NetworkService {
		svc := gw("refused-"+strings.ToLower(reason), vip6, udp, 443)
		svc.Status.Conditions = []metav1.Condition{{Type: typ, Status: metav1.ConditionFalse, Reason: reason}}
		return svc
	}
	noNodes := gw("no-nodes", vip6, udp, 443)
	noNodes.Status.Conditions = []metav1.Condition{{Type: bgpv1alpha1.ConditionTypeAccepted,
		Status: metav1.ConditionFalse, Reason: "NoGatewayNodes"}}
	newerRefused := listenerAt("late", 300, vip6)
	newerRefused.Status.Conditions = []metav1.Condition{{Type: galacticv1alpha1.EdgeListenerAccepted,
		Status: metav1.ConditionFalse, Reason: galacticv1alpha1.EdgeListenerReasonAddressClaimed}}
	// An older listener's service claims whenever it was created.
	olderListenersLateService := at(withRef(netService(gatewayNS, "older-tcp-443", vip4, tcp, 443), "older"), 500)

	tests := []struct {
		name      string
		listeners []galacticv1alpha1.EdgeListener
		services  []bgpv1alpha1.NetworkService
		want      string
	}{
		{"Nothing", nil, nil, ""},
		{"OtherPort", nil, []bgpv1alpha1.NetworkService{gw("a", vip6, udp, 8443)}, ""},
		{"OtherProtocol", nil, []bgpv1alpha1.NetworkService{gw("a", vip6, "sctp", 443)}, ""},
		{"OtherAddress", nil, []bgpv1alpha1.NetworkService{gw("a", "2001:db8:100::11", udp, 443)}, ""},
		{"GatewayService", nil, []bgpv1alpha1.NetworkService{gw("a", vip4, tcp, 443)},
			"NetworkService " + gatewayNS + "/a"},
		{"PortRange", nil, []bgpv1alpha1.NetworkService{ranged}, "NetworkService " + gatewayNS + "/range"},
		{"LeastName", nil, []bgpv1alpha1.NetworkService{gw("b", vip6, udp, 443), gw("a", vip4, udp, 443)},
			"NetworkService " + gatewayNS + "/a"},
		{"ProjectService", nil, []bgpv1alpha1.NetworkService{netService("tenant", "a", vip4, tcp, 443)}, ""},
		{"VIPClaimedOnNode", nil, []bgpv1alpha1.NetworkService{refusedBy("node-a/Programmed", "VIPClaimed")}, ""},
		{"VIPOutsidePool", nil, []bgpv1alpha1.NetworkService{
			refusedBy(bgpv1alpha1.ConditionTypeAccepted, "VIPOutsidePool")}, ""},
		{"OwnershipDenied", nil, []bgpv1alpha1.NetworkService{
			refusedBy(bgpv1alpha1.ConditionTypeAccepted, bgpv1alpha1.AcceptedReasonOwnershipDenied)}, ""},
		{"NoGatewayNodesStillClaims", nil, []bgpv1alpha1.NetworkService{noNodes},
			"NetworkService " + gatewayNS + "/no-nodes"},
		{"OwnService", []galacticv1alpha1.EdgeListener{self},
			[]bgpv1alpha1.NetworkService{withRef(netService(gatewayNS, "self-udp-443", vip6, udp, 443), "self")}, ""},
		{"OwnServiceElsewhere", []galacticv1alpha1.EdgeListener{self},
			[]bgpv1alpha1.NetworkService{withRef(netService("tenant", "x", vip6, udp, 443), "self")}, ""},
		{"NewerListener", []galacticv1alpha1.EdgeListener{self, listenerAt("newer", 200, vip6)}, nil, ""},
		{"NewerListenersService", []galacticv1alpha1.EdgeListener{self, listenerAt("newer", 200, vip6)},
			[]bgpv1alpha1.NetworkService{withRef(netService(gatewayNS, "newer-udp-443", vip6, udp, 443), "newer")}, ""},
		{"OlderListener", []galacticv1alpha1.EdgeListener{self, listenerAt("older", 50, vip4)}, nil,
			"EdgeListener " + gatewayNS + "/older"},
		{"SameAgeLesserName", []galacticv1alpha1.EdgeListener{self, listenerAt("peer", 100, vip6)}, nil,
			"EdgeListener " + gatewayNS + "/peer"},
		{"SameAgeGreaterName", []galacticv1alpha1.EdgeListener{self, listenerAt("then", 100, vip6)}, nil, ""},
		{"NewerService", nil, []bgpv1alpha1.NetworkService{newer}, ""},
		{"SameAgeService", nil, []bgpv1alpha1.NetworkService{sameAge}, "NetworkService " + gatewayNS + "/same"},
		{"NewerRefusedListenersService", []galacticv1alpha1.EdgeListener{self, newerRefused},
			[]bgpv1alpha1.NetworkService{withRef(netService(gatewayNS, "late-udp-443", vip6, udp, 443), "late")}, ""},
		{"OlderListenersServiceAfterSelf", []galacticv1alpha1.EdgeListener{self, listenerAt("older", 50, vip4)},
			[]bgpv1alpha1.NetworkService{olderListenersLateService}, "EdgeListener " + gatewayNS + "/older"},
		{"DeletingListener", []galacticv1alpha1.EdgeListener{self, deleting}, nil, ""},
		{"RefusedListener", []galacticv1alpha1.EdgeListener{self, refused}, nil, ""},
		{"RefusedListenersService", []galacticv1alpha1.EdgeListener{self, refused},
			[]bgpv1alpha1.NetworkService{withRef(netService(gatewayNS, "refused-udp-443", vip6, udp, 443), "refused")},
			"NetworkService " + gatewayNS + "/refused-udp-443"},
		{"StaleRefusal", []galacticv1alpha1.EdgeListener{self, stale}, nil, "EdgeListener " + gatewayNS + "/stale"},
		{"DeletingListenersService", []galacticv1alpha1.EdgeListener{self, deleting},
			[]bgpv1alpha1.NetworkService{withRef(netService(gatewayNS, "old-udp-443", vip6, udp, 443), "old-deleting")},
			"NetworkService " + gatewayNS + "/old-udp-443"},
		{"GoneListenersService", []galacticv1alpha1.EdgeListener{self},
			[]bgpv1alpha1.NetworkService{withRef(netService(gatewayNS, "gone-udp-443", vip6, udp, 443), "gone")},
			"NetworkService " + gatewayNS + "/gone-udp-443"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _ := claimedBy(&self, tt.listeners, tt.services)
			if got != tt.want {
				t.Errorf("claimedBy = %q, want %q", got, tt.want)
			}
		})
	}
}

// eligibleAttachment is an attachment as core and its node leave it once it
// is admitted, allocated, programmed and ready.
func eligibleAttachment() *galacticv1alpha1.EdgeAttachment {
	att := &galacticv1alpha1.EdgeAttachment{Status: galacticv1alpha1.EdgeAttachmentStatus{
		NodeName: "edge-1", VPC: "vpc", Address: "fd00:e1::101", HostLink: "eh0"}}
	for _, c := range []string{galacticv1alpha1.EdgeAttachmentAdmitted, galacticv1alpha1.EdgeAttachmentAllocated,
		galacticv1alpha1.EdgeAttachmentProgrammed, galacticv1alpha1.EdgeAttachmentReady} {
		meta.SetStatusCondition(&att.Status.Conditions, metav1.Condition{Type: c, Status: metav1.ConditionTrue,
			Reason: c})
	}
	return att
}

func TestAttachmentEligible(t *testing.T) {
	now := time.Unix(1000, 0)
	drain := func(deadline time.Time) func(*galacticv1alpha1.EdgeAttachment) {
		return func(a *galacticv1alpha1.EdgeAttachment) {
			meta.SetStatusCondition(&a.Status.Conditions, metav1.Condition{Type: galacticv1alpha1.EdgeAttachmentAdmitted,
				Status: metav1.ConditionFalse, Reason: string(admission.GrantRevoked)})
			meta.SetStatusCondition(&a.Status.Conditions, metav1.Condition{Type: galacticv1alpha1.EdgeAttachmentDraining,
				Status: metav1.ConditionTrue, Reason: string(admission.GrantRevoked)})
			if !deadline.IsZero() {
				a.Status.DrainDeadline = &metav1.Time{Time: deadline}
			}
		}
	}
	unset := func(cond string) func(*galacticv1alpha1.EdgeAttachment) {
		return func(a *galacticv1alpha1.EdgeAttachment) {
			meta.SetStatusCondition(&a.Status.Conditions, metav1.Condition{Type: cond, Status: metav1.ConditionFalse,
				Reason: "Test"})
		}
	}
	tests := []struct {
		name     string
		mutate   func(*galacticv1alpha1.EdgeAttachment)
		want     bool
		deadline time.Time
	}{
		{"Eligible", func(*galacticv1alpha1.EdgeAttachment) {}, true, time.Time{}},
		{"NotReady", unset(galacticv1alpha1.EdgeAttachmentReady), false, time.Time{}},
		{"NotProgrammed", unset(galacticv1alpha1.EdgeAttachmentProgrammed), false, time.Time{}},
		{"NotAllocated", unset(galacticv1alpha1.EdgeAttachmentAllocated), false, time.Time{}},
		{"NotAdmitted", unset(galacticv1alpha1.EdgeAttachmentAdmitted), false, time.Time{}},
		{"NoHostLink", func(a *galacticv1alpha1.EdgeAttachment) { a.Status.HostLink = "" }, false, time.Time{}},
		{"NoAddress", func(a *galacticv1alpha1.EdgeAttachment) { a.Status.Address = "" }, false, time.Time{}},
		{"Deleting", func(a *galacticv1alpha1.EdgeAttachment) {
			a.DeletionTimestamp = &metav1.Time{Time: now}
		}, false, time.Time{}},
		{"DrainingBeforeDeadline", drain(now.Add(time.Second)), true, now.Add(time.Second)},
		{"DrainingAtDeadline", drain(now), false, time.Time{}},
		{"DrainingNoDeadline", drain(time.Time{}), false, time.Time{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			att := eligibleAttachment()
			tt.mutate(att)
			got, deadline := attachmentEligible(att, now)
			if got != tt.want || !deadline.Equal(tt.deadline) {
				t.Errorf("attachmentEligible = %v, %v; want %v, %v", got, deadline, tt.want, tt.deadline)
			}
		})
	}
}

func TestProgrammed(t *testing.T) {
	l := listenerAt("l", 1, vip6)
	b := func(eligible, local, serving bool) backend {
		return backend{att: eligibleAttachment(), eligible: eligible, local: local, serving: serving}
	}
	unpublishable := b(true, false, false)
	unpublishable.unpublishable = `its address "192.0.2.50" is not a plain IPv6 address`
	tests := []struct {
		name     string
		accepted bool
		backends []backend
		status   metav1.ConditionStatus
		reason   string
	}{
		{"None", true, nil, metav1.ConditionFalse, galacticv1alpha1.EdgeListenerReasonNoBackends},
		{"Serving", true, []backend{b(true, false, true), b(true, true, false)}, metav1.ConditionTrue,
			galacticv1alpha1.EdgeListenerReasonBackendsReady},
		{"OnlyLocal", true, []backend{b(true, true, false), b(false, false, false)}, metav1.ConditionFalse,
			galacticv1alpha1.EdgeListenerReasonLocalBackendsExcluded},
		{"IneligibleLocal", true, []backend{b(false, true, false)}, metav1.ConditionFalse,
			galacticv1alpha1.EdgeListenerReasonNoBackends},
		{"NotAccepted", false, []backend{b(true, true, false)}, metav1.ConditionFalse,
			galacticv1alpha1.EdgeListenerReasonNoBackends},
		{"Unpublishable", true, []backend{unpublishable}, metav1.ConditionFalse,
			galacticv1alpha1.EdgeListenerReasonNoBackends},
	}
	if c := programmed(&l, true, []backend{unpublishable}); !strings.Contains(c.Message, "plain IPv6") ||
		strings.Contains(c.Message, "BGPVRFInstance") {
		t.Errorf("Programmed message for an unpublishable address = %q, want its cause and no VRF", c.Message)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := programmed(&l, tt.accepted, tt.backends)
			if c.Status != tt.status || c.Reason != tt.reason {
				t.Errorf("programmed = %s %s, want %s %s", c.Status, c.Reason, tt.status, tt.reason)
			}
		})
	}
}

// TestListenersAdvertisement: only an advertisement carrying the listener
// label and the listener's key is the listener's to update.
func TestListenersAdvertisement(t *testing.T) {
	l := listenerAt(publicListener, 1, vip6)
	key := crdnames.EdgeListenerKey(gatewayNS, publicListener)
	for _, tt := range []struct {
		name   string
		labels map[string]string
		want   bool
	}{
		{"Unlabelled", nil, false},
		{"KeyOnly", map[string]string{crdnames.LabelEdgeListenerKey: key}, false},
		{"OtherListener", map[string]string{crdnames.LabelEdgeListener: "uid",
			crdnames.LabelEdgeListenerKey: crdnames.EdgeListenerKey(gatewayNS, "other")}, false},
		{"Ours", map[string]string{crdnames.LabelEdgeListener: "uid", crdnames.LabelEdgeListenerKey: key}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			adv := &bgpv1alpha1.BGPAdvertisement{ObjectMeta: metav1.ObjectMeta{Labels: tt.labels}}
			if got := listenersAdvertisement(adv, &l); got != tt.want {
				t.Errorf("listenersAdvertisement = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestKeepsServing(t *testing.T) {
	const gen = 3
	accepted := func(status metav1.ConditionStatus, observed int64) []metav1.Condition {
		return []metav1.Condition{{Type: galacticv1alpha1.EdgeListenerAccepted, Status: status, ObservedGeneration: observed}}
	}
	admitted := func(status metav1.ConditionStatus) []metav1.Condition {
		return []metav1.Condition{{Type: attachment.ConditionServiceAdmitted, Status: status, ObservedGeneration: 1}}
	}
	tests := []struct {
		name     string
		listener []metav1.Condition
		service  []metav1.Condition
		want     bool
	}{
		{"accepted at current generation, service admitted earlier", accepted(metav1.ConditionTrue, gen), admitted(metav1.ConditionTrue), true},
		{"never accepted: Accepted False at current generation", accepted(metav1.ConditionFalse, gen), admitted(metav1.ConditionTrue), false},
		{"Accepted Unknown at current generation", accepted(metav1.ConditionUnknown, gen), admitted(metav1.ConditionTrue), false},
		{"accepted at an earlier generation", accepted(metav1.ConditionTrue, gen-1), admitted(metav1.ConditionTrue), false},
		{"no Accepted condition", nil, admitted(metav1.ConditionTrue), false},
		{"service never admitted", accepted(metav1.ConditionTrue, gen), nil, false},
		{"service earlier admission is False", accepted(metav1.ConditionTrue, gen), admitted(metav1.ConditionFalse), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := listenerAt("l", 1)
			l.Generation = gen
			l.Status.Conditions = tt.listener
			svc := &galacticv1alpha1.EdgeService{}
			svc.Generation = 2
			svc.Status.Conditions = tt.service
			if got := keepsServing(&l, svc); got != tt.want {
				t.Errorf("keepsServing = %v, want %v", got, tt.want)
			}
		})
	}
}
