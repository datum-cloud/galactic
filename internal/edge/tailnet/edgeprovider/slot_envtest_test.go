// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeprovider

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/provider"
	"go.datum.net/galactic/internal/edge/tailnet"
)

const gatewayNS = "gateway"

// healthListens records the health listeners the provider opens, on
// loopback in place of the attachment's VRF.
type healthListens struct {
	mu    sync.Mutex
	calls []string
}

func (h *healthListens) listen(ctx context.Context, vrf string, addr netip.Addr, _ uint16) (net.Listener, error) {
	h.mu.Lock()
	h.calls = append(h.calls, vrf+"/"+addr.String())
	h.mu.Unlock()
	return (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
}

func (h *healthListens) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.calls)
}

func withSlot(slot, slots int, service string, hl *healthListens) func(*Config) {
	return func(c *Config) {
		c.Slot, c.Slots = slot, slots
		c.Pod.Name = "tailnet-provider-" + strconv.Itoa(slot)
		c.SlotListener = SlotConfig{Namespace: gatewayNS, Service: service, HealthPort: 9191,
			ListenHealth: hl.listen}
	}
}

// createSlot writes slot's EdgeService and EdgeListener as tailnet-control
// does.
func createSlot(t *testing.T, c client.Client, slot int) {
	t.Helper()
	ctx := context.Background()
	if err := c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: gatewayNS}}); err != nil &&
		!apierrors.IsAlreadyExists(err) {
		t.Fatal(err)
	}
	cfg := tailnet.SlotConfig{Provider: providerName, Namespace: gatewayNS, Slots: slot + 1, BasePort: 41641,
		HealthPort: 9191, Addresses: []netip.Addr{netip.MustParseAddr("2001:db8::64")}}
	vpc := &cloudv1alpha1.VPC{ObjectMeta: metav1.ObjectMeta{Name: "edge-ingress-" + providerName, UID: "ingress-uid"},
		Spec: cloudv1alpha1.VPCSpec{Networks: []cloudv1alpha1.Network{"fd00:ffff:0:7::/64"}}}
	svc, err := tailnet.DesiredSlotService(cfg, slot, vpc)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Create(ctx, svc); err != nil {
		t.Fatal(err)
	}
	if err := c.Create(ctx, tailnet.DesiredSlotListener(cfg, slot)); err != nil {
		t.Fatal(err)
	}
}

func (h *harness) slotAttachment(slot int) (*galacticv1alpha1.EdgeAttachment, error) {
	ctx := context.Background()
	var svc galacticv1alpha1.EdgeService
	if err := h.c.Get(ctx, types.NamespacedName{Namespace: gatewayNS, Name: tailnet.SlotName(slot)}, &svc); err != nil {
		return nil, err
	}
	var att galacticv1alpha1.EdgeAttachment
	err := h.c.Get(ctx, client.ObjectKey{Namespace: podNS, Name: provider.AttachmentName(string(svc.UID), testPodUID)},
		&att)
	return &att, err
}

// programSlot writes the status core and galactic-edge write once they
// admit and program the slot attachment. The provider writes the same
// status, so a conflicting write is read again and retried.
func (h *harness) programSlot(slot int) *galacticv1alpha1.EdgeAttachment {
	h.t.Helper()
	var att *galacticv1alpha1.EdgeAttachment
	h.eventually("the slot attachment programmed", func() bool {
		var err error
		if att, err = h.slotAttachment(slot); err != nil {
			return false
		}
		for _, typ := range []string{galacticv1alpha1.EdgeAttachmentAdmitted,
			galacticv1alpha1.EdgeAttachmentProgrammed} {
			meta.SetStatusCondition(&att.Status.Conditions, metav1.Condition{Type: typ,
				Status: metav1.ConditionTrue, Reason: testReason, ObservedGeneration: att.Generation})
		}
		att.Status.NodeName, att.Status.PodVRF, att.Status.HostLink = nodeName, "vrf-slot", "hostslot"
		att.Status.Address = "fd00:ffff:0:7::1"
		err = h.c.Status().Update(context.Background(), att)
		if err != nil && !apierrors.IsConflict(err) {
			h.t.Fatal(err)
		}
		return err == nil
	})
	return att
}

// setBackend writes the slot listener's status as core does: att is a
// backend, serving or not, and Programmed False with reason when not.
func (h *harness) setBackend(slot int, att *galacticv1alpha1.EdgeAttachment, serving bool, reason string) {
	h.t.Helper()
	ctx := context.Background()
	var l galacticv1alpha1.EdgeListener
	if err := h.c.Get(ctx, types.NamespacedName{Namespace: gatewayNS, Name: tailnet.SlotName(slot)}, &l); err != nil {
		h.t.Fatal(err)
	}
	l.Status.Backends = []galacticv1alpha1.EdgeListenerBackend{{Attachment: att.Namespace + "/" + att.Name,
		UID: string(att.UID), Node: nodeName, Address: att.Status.Address, HostLink: "hostslot", Serving: serving}}
	status, why := metav1.ConditionTrue, galacticv1alpha1.EdgeListenerReasonBackendsReady
	if !serving {
		status, why = metav1.ConditionFalse, reason
	}
	meta.SetStatusCondition(&l.Status.Conditions, metav1.Condition{Type: galacticv1alpha1.EdgeListenerProgrammed,
		Status: status, Reason: why, ObservedGeneration: l.Generation})
	if err := h.c.Status().Update(ctx, &l); err != nil {
		h.t.Fatal(err)
	}
}

// claimed reports whether the route of shard has an unreleased claim by
// this pod.
func (h *harness) claimed(shard netip.Prefix) bool {
	r, err := h.route(shard)
	return err == nil && r.Spec.Claim != nil && !r.Spec.Claim.Released && r.Spec.Claim.HolderPodUID == testPodUID
}

// TestSlotOrdinalRefused: a pod with ordinal 2 told to attach to slot 1's
// EdgeService refuses, and requests no attachment to it.
func TestSlotOrdinalRefused(t *testing.T) {
	hl := &healthListens{}
	h := start(t, withSlot(2, 3, tailnet.SlotName(1), hl))
	createSlot(t, h.c, 1)
	h.eventually("the refusal", func() bool {
		return strings.Contains(h.p.slotRefusal(), ErrWrongSlot.Error())
	})
	time.Sleep(200 * time.Millisecond)
	var list galacticv1alpha1.EdgeAttachmentList
	if err := h.c.List(context.Background(), &list, client.InNamespace(podNS)); err != nil {
		t.Fatal(err)
	}
	for _, a := range list.Items {
		if a.Spec.ServiceRef.Namespace == gatewayNS {
			t.Errorf("attachment %s to slot service %s requested", a.Name, a.Spec.ServiceRef.Name)
		}
	}
	if hl.count() != 0 || h.p.mayHoldShards() {
		t.Error("a refused slot serves its health port or may hold shards")
	}
	err := h.p.checkSlotService(&galacticv1alpha1.EdgeService{
		ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{tailnet.SlotLabel: "1"}},
		Spec:       galacticv1alpha1.EdgeServiceSpec{ProviderRef: galacticv1alpha1.EdgeProviderReference{Name: providerName}},
	})
	if !errors.Is(err, ErrWrongSlot) {
		t.Errorf("checkSlotService = %v, want ErrWrongSlot", err)
	}
}

// TestSlotBackendGatesShards: the pod attaches to its own slot's service,
// serves the health port on the attachment, and claims its shards only
// while the slot listener reports its backend serving. A backend that
// stops serving, as with LocalBackendsExcluded, releases every shard; one
// that serves again claims them again.
func TestSlotBackendGatesShards(t *testing.T) {
	hl := &healthListens{}
	h := start(t, withSlot(0, 2, "", hl))
	createSlot(t, h.c, 0)
	h.program()
	att := h.programSlot(0)

	caps := att.Spec.Capabilities
	if len(caps) != 1 || caps[0].Name != SocketAccess || att.Spec.PacketDevice != nil {
		t.Errorf("slot attachment capabilities %v, packet device %v", caps, att.Spec.PacketDevice)
	}
	h.eventually("the health port", func() bool { return hl.count() == 1 })
	h.eventually("the slot attachment Ready", func() bool {
		cur, err := h.slotAttachment(0)
		return err == nil && meta.IsStatusConditionTrue(cur.Status.Conditions, galacticv1alpha1.EdgeAttachmentReady)
	})
	h.eventually("the engine", func() bool { return h.engine() != nil })

	shards, _ := tailnet.ShardPrefixes(h.tn)
	time.Sleep(200 * time.Millisecond)
	if _, err := h.route(shards[0]); !apierrors.IsNotFound(err) {
		t.Fatalf("a shard was claimed before the listener reported the pod serving: %v", err)
	}

	h.setBackend(0, att, true, "")
	for _, s := range []netip.Prefix{shards[0], shards[2]} {
		h.eventually("the claim of "+s.String(), func() bool { return h.claimed(s) })
	}

	h.setBackend(0, att, false, galacticv1alpha1.EdgeListenerReasonLocalBackendsExcluded)
	for _, s := range []netip.Prefix{shards[0], shards[2]} {
		h.eventually("the release of "+s.String(), func() bool {
			r, err := h.route(s)
			return err == nil && r.Spec.Claim != nil && r.Spec.Claim.Released
		})
	}
	time.Sleep(200 * time.Millisecond)
	if h.claimed(shards[0]) {
		t.Error("shard 0 claimed again while the backend does not serve")
	}

	h.setBackend(0, att, true, "")
	for _, s := range []netip.Prefix{shards[0], shards[2]} {
		h.eventually("the new claim of "+s.String(), func() bool { return h.claimed(s) })
	}
	if hl.count() != 1 {
		t.Errorf("the health port was opened %d times, want once", hl.count())
	}

	// Shutdown deletes the slot attachment too.
	h.cancel()
	if err := <-h.done; err != nil {
		t.Errorf("Run: %v", err)
	}
	h.done <- nil
	cur, err := h.slotAttachment(0)
	if err == nil && cur.DeletionTimestamp == nil {
		t.Error("slot attachment not deleted on shutdown")
	}
}
