// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package crdnames

import (
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/util/validation"
)

func TestServiceVIPBindingName(t *testing.T) {
	base := ServiceVIPBindingName("web", "node-a", "2001:db8::1", "fd00:10::1", 8443)
	if errs := validation.IsDNS1123Subdomain(base); len(errs) > 0 {
		t.Fatalf("ServiceVIPBindingName = %q is not a valid object name: %v", base, errs)
	}
	if !strings.HasPrefix(base, "web-node-a-") {
		t.Errorf("ServiceVIPBindingName = %q, want prefix %q", base, "web-node-a-")
	}
	if again := ServiceVIPBindingName("web", "node-a", "2001:db8::1", "fd00:10::1", 8443); again != base {
		t.Errorf("ServiceVIPBindingName is not deterministic: %q then %q", base, again)
	}

	// Every part of the identity changes the name: in particular two backends
	// of one VIP on one node must never share an object.
	for name, other := range map[string]string{
		"rule":    ServiceVIPBindingName("api", "node-a", "2001:db8::1", "fd00:10::1", 8443),
		"node":    ServiceVIPBindingName("web", "node-b", "2001:db8::1", "fd00:10::1", 8443),
		"vip":     ServiceVIPBindingName("web", "node-a", "2001:db8::2", "fd00:10::1", 8443),
		"backend": ServiceVIPBindingName("web", "node-a", "2001:db8::1", "fd00:10::2", 8443),
		"port":    ServiceVIPBindingName("web", "node-a", "2001:db8::1", "fd00:10::1", 8444),
	} {
		if other == base {
			t.Errorf("changing the %s left the name unchanged: %q", name, base)
		}
	}

	longRule, longNode := strings.Repeat("r", 200), strings.Repeat("n", 200)+".example"
	long := ServiceVIPBindingName(longRule, longNode, "2001:db8::1", "fd00:10::1", 1)
	if errs := validation.IsDNS1123Subdomain(long); len(errs) > 0 {
		t.Errorf("ServiceVIPBindingName with long names = %q is not a valid object name: %v", long, errs)
	}
}

// testVPC, testVPCBase62, and testAttachment are shared across this file's
// table-driven tests — the same (vpc, attachment)-shaped fixtures recur
// across BGPVRFInstanceName/BGPAdvertisementName/TenantIdentifier. Only the
// first two go through nameSegment's hex encoding (they end up in a
// Kubernetes object name, which must be a lowercase RFC 1123 subdomain);
// TenantIdentifier deliberately doesn't — see its own doc comment.
const (
	testVPC              = "abc"
	testVPCBase62        = "0000000jU"
	testAttachment       = "def"
	testAttachmentBase62 = "00G"
	testNodeName         = "dfw-worker"

	// testTenantID and testTenantIDBase62 are the already-joined
	// (vpc, attachment) identifiers for the pairs above -- shared across
	// the table-driven tests that need the formatted form rather than the
	// two raw parts.
	testTenantID       = testVPC + "-" + testAttachment
	testTenantIDBase62 = testVPCBase62 + "-" + testAttachmentBase62
)

func TestBGPVRFInstanceName(t *testing.T) {
	tests := []struct{ vpc, nodeName, want string }{
		{testVPC, "worker-1", "98de-worker-1"},
		{testVPCBase62, testNodeName, "4d2-" + testNodeName},
	}
	for _, tt := range tests {
		got := BGPVRFInstanceName(tt.vpc, tt.nodeName)
		if got != tt.want {
			t.Errorf("BGPVRFInstanceName(%q, %q) = %q, want %q", tt.vpc, tt.nodeName, got, tt.want)
		}
	}
}

// TestBGPVRFInstanceNameSharedAcrossAttachments verifies that two different
// attachments (vpcAttachment values) on the same VPC and node converge on
// the identical BGPVRFInstance name — the whole point of keying this by
// (vpc, node) instead of (vpc, vpcAttachment).
func TestBGPVRFInstanceNameSharedAcrossAttachments(t *testing.T) {
	const vpc, nodeName = testVPC, testNodeName
	first := BGPVRFInstanceName(vpc, nodeName)
	second := BGPVRFInstanceName(vpc, nodeName)
	if first != second {
		t.Errorf("BGPVRFInstanceName(%q, %q) should be stable regardless of caller/attachment, got %q and %q",
			vpc, nodeName, first, second)
	}
}

func TestBGPAdvertisementName(t *testing.T) {
	tests := []struct{ vpc, attachment, nodeName, want string }{
		{testVPC, testAttachment, "worker-1", "98de-c6a7-worker-1"},
		{testVPCBase62, testAttachmentBase62, testNodeName, "4d2-2a-" + testNodeName},
	}
	for _, tt := range tests {
		got := BGPAdvertisementName(tt.vpc, tt.attachment, tt.nodeName)
		if got != tt.want {
			t.Errorf("BGPAdvertisementName(%q, %q, %q) = %q, want %q", tt.vpc, tt.attachment, tt.nodeName, got, tt.want)
		}
	}
}

// TestBGPAdvertisementNameDistinguishesNodes verifies that the same
// (vpc, vpcAttachment) pair on two different nodes produces two different
// BGPAdvertisement names -- the whole point of adding node to this key: a
// multi-replica Deployment scheduled across nodes shares one VPCAttachment
// identity, and each replica's own node must get its own BGPAdvertisement
// rather than the two clobbering each other (see BGPAdvertisementName's own
// doc comment for the bug this fixes).
func TestBGPAdvertisementNameDistinguishesNodes(t *testing.T) {
	const vpc, attachment = testVPC, testAttachment
	first := BGPAdvertisementName(vpc, attachment, "worker-a")
	second := BGPAdvertisementName(vpc, attachment, "worker-b")
	if first == second {
		t.Errorf("BGPAdvertisementName(%q, %q, ...) produced the same name %q for two different nodes",
			vpc, attachment, first)
	}
}

func TestTenantIdentifier(t *testing.T) {
	tests := []struct{ vpc, attachment, want string }{
		{testVPC, testAttachment, testTenantID},
		{testVPCBase62, testAttachmentBase62, testTenantIDBase62},
	}
	for _, tt := range tests {
		got := TenantIdentifier(tt.vpc, tt.attachment)
		if got != tt.want {
			t.Errorf("TenantIdentifier(%q, %q) = %q, want %q", tt.vpc, tt.attachment, got, tt.want)
		}
	}
}

// TestTenantIdentifierDoesNotMatchBGPAdvertisementName documents a
// deliberate divergence: the two used to format a (vpc, attachment) pair
// identically, back when neither went through nameSegment's hex encoding.
// That's no longer true for BGPAdvertisementName (a Kubernetes object name,
// which must be a lowercase RFC 1123 subdomain), but TenantIdentifier (a
// label/annotation *value*, which permits uppercase) deliberately stays
// unencoded — see its own doc comment for why a plain string split
// recovering the original vpc depends on that.
func TestTenantIdentifierDoesNotMatchBGPAdvertisementName(t *testing.T) {
	const vpc, attachment, nodeName = testVPC, testAttachment, "worker-1"
	if got, other := TenantIdentifier(vpc, attachment), BGPAdvertisementName(vpc, attachment, nodeName); got == other {
		t.Errorf("TenantIdentifier(%q, %q) = %q unexpectedly matches BGPAdvertisementName() -- "+
			"if nameSegment's encoding changed to make these equal again, TenantIdentifier's "+
			"raw-value recoverability guarantee needs re-verifying, not just this test updating",
			vpc, attachment, got)
	}
}

func TestParseTenantIdentifier(t *testing.T) {
	tests := []struct {
		name           string
		id             string
		wantVPC        string
		wantAttachment string
		wantOK         bool
	}{
		{"simple", testTenantID, testVPC, testAttachment, true},
		{"base62 vpc", testTenantIDBase62, testVPCBase62, testAttachmentBase62, true},
		{"no separator", "abcdef", "", "", false},
		{"empty vpc", "-def", "", "", false},
		{"empty attachment", "abc-", "", "", false},
		{"empty string", "", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotVPC, gotAttachment, gotOK := ParseTenantIdentifier(tt.id)
			if gotOK != tt.wantOK || gotVPC != tt.wantVPC || gotAttachment != tt.wantAttachment {
				t.Errorf("ParseTenantIdentifier(%q) = (%q, %q, %v), want (%q, %q, %v)",
					tt.id, gotVPC, gotAttachment, gotOK, tt.wantVPC, tt.wantAttachment, tt.wantOK)
			}
		})
	}
}

// TestParseTenantIdentifierRoundTrip verifies ParseTenantIdentifier inverts
// TenantIdentifier for arbitrary base62 (vpc, vpcAttachment) pairs — the
// property #855's ingress sidecar reconciler actually relies on.
func TestParseTenantIdentifierRoundTrip(t *testing.T) {
	tests := []struct{ vpc, attachment string }{
		{testVPC, testAttachment},
		{testVPCBase62, testAttachmentBase62},
		{"0", "0"},
		{"Zz9", "aB0"},
	}
	for _, tt := range tests {
		id := TenantIdentifier(tt.vpc, tt.attachment)
		gotVPC, gotAttachment, ok := ParseTenantIdentifier(id)
		if !ok || gotVPC != tt.vpc || gotAttachment != tt.attachment {
			t.Errorf("ParseTenantIdentifier(TenantIdentifier(%q, %q)) = (%q, %q, %v), want (%q, %q, true)",
				tt.vpc, tt.attachment, gotVPC, gotAttachment, ok, tt.vpc, tt.attachment)
		}
	}
}

func TestEndpointSliceName(t *testing.T) {
	tests := []string{"my-pod", "web-0", "vm-workload-abc123"}
	for _, podName := range tests {
		if got := EndpointSliceName(podName); got != podName {
			t.Errorf("EndpointSliceName(%q) = %q, want %q", podName, got, podName)
		}
	}
}

// TestAnnotationKeyNameLength verifies that every annotation key builder
// stays within Kubernetes' 63-byte limit on the "name" part of an
// annotation key (the segment after the last "/"), using a realistic
// 64-character container ID (containerd/Docker use full SHA256 hex
// digests). This guards against a real production incident:
// containerIDLen was sized for the old "allocated-subnet." prefix (17
// bytes) and wasn't updated when the prefix grew by 5 bytes to
// "allocated-subnet-ipv6."/"-ipv4." — every BGPAdvertisement apply failed
// with "name part must be no more than 63 bytes" until fixed.
func TestAnnotationKeyNameLength(t *testing.T) {
	const maxAnnotationNameLen = 63
	// A realistic full-length container ID (64 hex chars, as containerd/Docker use).
	fullContainerID := strings.Repeat("a", 64)

	tests := []struct {
		name string
		key  string
	}{
		{"SubnetKeyIPv6", SubnetKeyIPv6(fullContainerID)},
		{"SubnetKeyIPv4", SubnetKeyIPv4(fullContainerID)},
		{"NetNSKey", NetNSKey(fullContainerID)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			slash := strings.LastIndex(tt.key, "/")
			namePart := tt.key
			if slash != -1 {
				namePart = tt.key[slash+1:]
			}
			if len(namePart) > maxAnnotationNameLen {
				t.Errorf("%s(%d-char containerID) name part %q is %d bytes, want <= %d",
					tt.name, len(fullContainerID), namePart, len(namePart), maxAnnotationNameLen)
			}
		})
	}
}

// TestCRDNamesAreValidObjectNames covers the reason nameSegment exists: base62
// (baseconv Digits62) encodes the value 36 as "A", so a realistic randomly
// generated 48-bit VPC identifier almost always carries uppercase, and
// metadata.name must be a lowercase RFC 1123 subdomain.
func TestCRDNamesAreValidObjectNames(t *testing.T) {
	// Real base62 renderings of 48-bit VPC identifiers, plus the smallest
	// values that produce an uppercase character at all.
	vpcs := []string{"1dLaEmCAp", testVPCBase62, "A", "zZ", "ZZZZZZZZZ", "10"}
	attachments := []string{"A", "00G", "ZZZ", "20"}
	nodes := []string{testNodeName, "iad-worker-control-plane"}

	for _, vpc := range vpcs {
		for _, node := range nodes {
			assertValidObjectName(t, "BGPVRFInstanceName", BGPVRFInstanceName(vpc, node))
		}
		for _, att := range attachments {
			for _, node := range nodes {
				assertValidObjectName(t, "BGPAdvertisementName", BGPAdvertisementName(vpc, att, node))
			}
		}
	}
}

// TestNameSegmentFallbackIsValid covers identifiers that are not valid base62
// at all (nothing in production should produce one, but a name must never be
// rejected by the API server because of it).
func TestNameSegmentFallbackIsValid(t *testing.T) {
	for _, id := range []string{"vpc-other", "", "attach-a", "Not/Base62"} {
		got := nameSegment(id)
		assertValidObjectName(t, "nameSegment", got+"-node")
		if got != nameSegment(id) {
			t.Errorf("nameSegment(%q) is not deterministic", id)
		}
		if !strings.HasPrefix(got, "x") {
			t.Errorf("nameSegment(%q) = %q, want the non-base62 fallback prefix %q", id, got, "x")
		}
	}
}

// TestNameSegmentDistinguishesCase guards the property a plain strings.ToLower
// would lose: base62 "A" is 36 and "a" is 10, two different identifiers.
func TestNameSegmentDistinguishesCase(t *testing.T) {
	if nameSegment("A") == nameSegment("a") {
		t.Errorf("nameSegment collapsed distinct base62 identifiers %q and %q onto %q", "A", "a", nameSegment("A"))
	}
}

// TestVPCSegmentSharedByBothNames is what internal/gc's orphan rule depends on:
// it matches a BGPVRFInstance against the BGPAdvertisements of the same VPC by
// cutting each name at the first '-', so both helpers must encode the VPC
// identically — including when the node name itself contains '-'.
func TestVPCSegmentSharedByBothNames(t *testing.T) {
	const vpc, att, node = "1dLaEmCAp", "2Bc", "dfw-worker-control"
	advVPC, _, _ := strings.Cut(BGPAdvertisementName(vpc, att, node), "-")
	vrfVPC, _, _ := strings.Cut(BGPVRFInstanceName(vpc, node), "-")
	if advVPC != vrfVPC || advVPC != VPCSegment(vpc) {
		t.Errorf("VPC segments disagree: advertisement %q, VRF instance %q, VPCSegment %q", advVPC, vrfVPC, VPCSegment(vpc))
	}
}

// TestEdgeListenerAdvertisementName: a listener attachment's advertisement
// is a valid object name, never a route's, and is not labelled as a route's,
// which galactic-router would advertise only behind a forwarding gate.
func TestEdgeListenerAdvertisementName(t *testing.T) {
	const uid = "0f3c9a1e-6b2d-4e8f-9a7c-1d2e3f4a5b6c"
	got := EdgeListenerAdvertisementName(uid)
	assertValidObjectName(t, "EdgeListenerAdvertisementName", got)
	if got == EdgeAdvertisementName(uid) {
		t.Errorf("a listener attachment's advertisement shares the name %q of a route's", got)
	}
	if LabelEdgeListener == LabelEdgeRoute || LabelEdgeListenerAttachment == LabelEdgeRoute {
		t.Error("a listener attachment's advertisement carries the edge route label")
	}
	key := EdgeListenerKey("galactic-system", strings.Repeat("a", 253))
	if errs := validation.IsValidLabelValue(key); len(errs) > 0 {
		t.Errorf("EdgeListenerKey = %q is not a label value: %v", key, errs)
	}
	if key == EdgeListenerKey("galactic-system", strings.Repeat("a", 252)) {
		t.Error("EdgeListenerKey collides for distinct listeners")
	}
}

func assertValidObjectName(t *testing.T, who, name string) {
	t.Helper()
	if errs := validation.IsDNS1123Subdomain(name); len(errs) > 0 {
		t.Errorf("%s produced %q, which is not a valid Kubernetes object name: %v", who, name, errs)
	}
	if name != strings.ToLower(name) {
		t.Errorf("%s produced %q, which contains uppercase characters", who, name)
	}
}
