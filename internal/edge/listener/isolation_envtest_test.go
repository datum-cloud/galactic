// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package listener

import (
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/cloud/identifier"
)

// programmedMessage reads the listener "public"'s Programmed message.
func (f *fixture) programmedMessage() string {
	f.t.Helper()
	c := meta.FindStatusCondition(f.listener("public").Status.Conditions, galacticv1alpha1.EdgeListenerProgrammed)
	if c == nil {
		return ""
	}
	return c.Message
}

// TestListenerOtherGVPC checks that an attachment against the listener's
// EdgeService that is in another gVPC than the listener's ingress gVPC
// never serves and is never published, even where its own gVPC has a VRF
// it could be published into, and that Programmed names the cause.
func TestListenerOtherGVPC(t *testing.T) {
	f := startAPI(t)
	vpc, svc := f.acceptedListener()
	other, err := identifier.VPCBase62(ingressIdentity + 9)
	if err != nil {
		t.Fatal(err)
	}
	// Both gVPCs have a VRF on the node, so only the gVPC check stands
	// between the attachment and publication.
	f.vrf(vpc, nodeA, "router-a", 5)
	f.vrf(&cloudv1alpha1.VPC{Status: cloudv1alpha1.VPCStatus{VPC: other}}, nodeA, "router-a", 6)
	a := f.newBackend("a", svc, vpc, nodeA, 1)
	f.expectPublished(a, true)
	f.attachmentStatus(a, func(s *galacticv1alpha1.EdgeAttachmentStatus) { s.VPC = other })
	f.expectPublished(a, false)
	f.expectCondition("public", galacticv1alpha1.EdgeListenerProgrammed, metav1.ConditionFalse,
		galacticv1alpha1.EdgeListenerReasonNoBackends)
	eventually(t, "Programmed to name the other gVPC", func() bool {
		return strings.Contains(f.programmedMessage(), "is in gVPC "+other)
	})
	never(t, "served or published an attachment in another gVPC", func() bool {
		return f.serving()[a.att.Name] || f.advertisement(a) != nil
	})
}
