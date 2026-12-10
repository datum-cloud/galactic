// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeprovider

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/tailnet/datapath"
	"go.datum.net/galactic/internal/edge/tailnet/external"
	"go.datum.net/galactic/internal/edge/tailnet/tailnettest"
)

// Synthetic values for the external tests: the customer's tag and keys,
// the gVPC prefix an ExternalTailnet advertises and its client pool.
const (
	externalTag  = "tag:datum-edge"
	otherTag     = "tag:datum-prod"
	validKey     = "tskey-auth-kTEST-valid"
	unknownKey   = "tskey-auth-kTEST-unknown"
	externalHost = "datum-prod-0"
	externalName = "corp"
)

var (
	externalPrefix = netip.MustParsePrefix("2001:db8:7::/64")
	externalPool   = netip.MustParsePrefix("2001:db8:7:ffff::/120")
)

// externalHarness is a provider in external mode whose engines are real
// and register with an in-process customer control server.
type externalHarness struct {
	*harness
	tc *tailnettest.CustomerControl
	et *galacticv1alpha1.ExternalTailnet

	mu      sync.Mutex
	params  []EngineParams
	started int // engines that finished starting
	logouts int
}

// externalOptions change the objects startExternal creates.
type externalOptions struct {
	// key is the auth key in the key copy.
	key string
	// ownerUID replaces the EdgeService's controller UID when set.
	ownerUID types.UID
	// keyUID replaces the key copy's ExternalTailnet UID label when set.
	keyUID string
}

// loggingEngine records an engine's logout.
type loggingEngine struct {
	*datapath.Engine
	h *externalHarness
}

func (e loggingEngine) Logout(ctx context.Context) error {
	e.h.mu.Lock()
	e.h.logouts++
	e.h.mu.Unlock()
	return e.Engine.Logout(ctx)
}

// startExternal creates an ExternalTailnet, the EdgeService and key copy
// tailnet-control derives from it, and a provider in external mode, slot 0
// of 1, whose engines register with a customer control server that accepts
// only validKey.
func startExternal(t *testing.T, o externalOptions) *externalHarness {
	t.Helper()
	c := startAPI(t)
	ctx := context.Background()
	tc := tailnettest.New(t, validKey, externalTag, otherTag)
	et := &galacticv1alpha1.ExternalTailnet{
		ObjectMeta: metav1.ObjectMeta{Namespace: tenantNS, Name: externalName},
		Spec: galacticv1alpha1.ExternalTailnetSpec{
			VPCRef:             galacticv1alpha1.EdgeVPCReference{Name: "prod", UID: "vpc-uid"},
			AuthKeySecretRef:   galacticv1alpha1.ExternalTailnetSecretKeyReference{Name: "tskey", Key: "key"},
			Tags:               []string{externalTag},
			AdvertisedPrefixes: []string{externalPrefix.String()},
		},
	}
	if err := c.Create(ctx, et); err != nil {
		t.Fatal(err)
	}
	svc := external.DesiredEdgeService(et, providerName, externalPool, external.TailnetPrefix)
	if o.ownerUID != "" {
		svc.OwnerReferences[0].UID = o.ownerUID
	}
	if err := c.Create(ctx, svc); err != nil {
		t.Fatal(err)
	}
	keyCopy := external.DesiredKeyCopy(et, podNS, []byte(o.key))
	if o.keyUID != "" {
		keyCopy.Labels[external.LabelUID] = o.keyUID
	}
	if err := c.Create(ctx, keyCopy); err != nil {
		t.Fatal(err)
	}

	h := &externalHarness{harness: &harness{t: t, c: c, clk: &clock{}, svc: svc, done: make(chan error, 1)},
		tc: tc, et: et}
	h.launch(Config{
		Client: c, Provider: providerName, Mode: ModeExternal, Slot: 0, Slots: 1, Claims: h.claims(),
		Pod: Pod{Namespace: podNS, Name: "tailnet-provider-0", UID: testPodUID, Node: nodeName, BootID: "boot"},
		OpenDevice: func(string) (datapath.PacketDevice, error) {
			return &packetDevice{closed: make(chan struct{})}, nil
		},
		StartEngine: func(ctx context.Context, p EngineParams) (Engine, error) {
			h.mu.Lock()
			h.params = append(h.params, p)
			h.mu.Unlock()
			// The API accepts only Tailscale's control server; the test
			// registers with its own.
			e, err := datapath.StartEngine(ctx, datapath.EngineConfig{
				ControlURL: tc.URL(), AuthKey: p.AuthKey, Hostname: p.Hostname, Tags: p.Tags,
				Dir: t.TempDir(), TUN: p.TUN, Routes: p.Routes,
			})
			if err != nil {
				return nil, err
			}
			h.mu.Lock()
			h.started++
			h.mu.Unlock()
			return loggingEngine{Engine: e, h: h}, nil
		},
		EngineTimeout: 20 * time.Second,
		Tick:          20 * time.Millisecond, Renew: 20 * time.Millisecond,
		Log: testLog(),
	})
	return h
}

func (h *externalHarness) starts() []EngineParams {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.params)
}

func (h *externalHarness) report() (*galacticv1alpha1.ExternalTailnetReport, error) {
	var r galacticv1alpha1.ExternalTailnetReport
	err := h.c.Get(context.Background(), client.ObjectKey{Namespace: podNS,
		Name: ReportName(testPodUID, string(h.svc.UID))}, &r)
	return &r, err
}

// waitReport waits until the report satisfies cond.
func (h *externalHarness) waitReport(what string, cond func(galacticv1alpha1.ExternalTailnetReportSpec) bool) {
	h.t.Helper()
	h.eventually(what, func() bool {
		r, err := h.report()
		return err == nil && cond(r.Spec)
	})
}

// quiet waits a while for nothing to happen: long enough for many
// reconcile passes.
func quiet() { time.Sleep(time.Second) }

// TestExternalRegisters: once its attachment is programmed, an instance
// registers with the ExternalTailnet's auth key and tags under a hostname
// from the gVPC and its slot, advertises the gVPC prefixes, and reports
// them approved and itself primary once the tailnet approves them.
func TestExternalRegisters(t *testing.T) {
	h := startExternal(t, externalOptions{key: validKey})
	h.program()
	h.waitReport("the instance registered", func(s galacticv1alpha1.ExternalTailnetReportSpec) bool {
		return s.Registered && s.NodeID != "" && len(s.TailnetAddresses) > 0
	})

	starts := h.starts()
	if len(starts) != 1 {
		t.Fatalf("%d engine starts, want 1", len(starts))
	}
	p := starts[0]
	if p.ControlURL != galacticv1alpha1.ExternalTailnetControlURL || p.Hostname != externalHost ||
		!slices.Equal(p.Tags, []string{externalTag}) || p.AuthKey != validKey {
		t.Errorf("engine params: control %q, hostname %q, tags %v", p.ControlURL, p.Hostname, p.Tags)
	}
	routes, ok := h.tc.Advertised(externalHost)
	if !ok || !slices.Equal(routes, []netip.Prefix{externalPrefix}) {
		t.Fatalf("%s advertises %v (online %v), want %v", externalHost, routes, ok, externalPrefix)
	}
	r, err := h.report()
	if err != nil {
		t.Fatal(err)
	}
	if r.Spec.RoutesApproved || r.Spec.Primary {
		t.Errorf("routes approved %v, primary %v before the tailnet approved them", r.Spec.RoutesApproved,
			r.Spec.Primary)
	}
	if r.Spec.PodUID != testPodUID || r.Spec.ServiceRef.UID != string(h.svc.UID) ||
		r.Spec.InstanceRef.Name != h.p.inst.Name || r.Spec.Rejection != "" {
		t.Errorf("report spec %+v", r.Spec)
	}

	h.tc.Approve(externalPrefix)
	h.waitReport("the routes approved", func(s galacticv1alpha1.ExternalTailnetReportSpec) bool {
		return s.Registered && s.RoutesApproved && s.Primary
	})
	if !h.p.Ready() {
		t.Error("the instance is not ready while it serves its only attachment")
	}
}

// TestExternalRejectedKey: a key the tailnet refuses reports
// CredentialsRejected, and the instance does not try the same key again
// within rejectBackoff.
// Once the key copy changes, the instance registers.
func TestExternalRejectedKey(t *testing.T) {
	h := startExternal(t, externalOptions{key: unknownKey})
	h.program()
	h.waitReport("the key rejected", func(s galacticv1alpha1.ExternalTailnetReportSpec) bool {
		return !s.Registered && s.Rejection == galacticv1alpha1.ExternalTailnetReportCredentialsRejected
	})
	tries := len(h.starts())
	quiet()
	if got := len(h.starts()); got != tries {
		t.Fatalf("%d engine starts after the rejection, want %d: the same key was tried again", got, tries)
	}
	if got := h.tc.Members(); len(got) != 0 {
		t.Fatalf("tailnet members %v with a rejected key", got)
	}
	if !h.p.Ready() {
		t.Error("a rejected key made the instance unready")
	}

	ctx := context.Background()
	var s corev1.Secret
	if err := h.c.Get(ctx, client.ObjectKey{Namespace: podNS, Name: external.KeyCopyName(h.et.UID)}, &s); err != nil {
		t.Fatal(err)
	}
	s.Data[external.KeyCopyDataKey] = []byte(validKey)
	if err := h.c.Update(ctx, &s); err != nil {
		t.Fatal(err)
	}
	h.waitReport("the instance registered with the new key", func(s galacticv1alpha1.ExternalTailnetReportSpec) bool {
		return s.Registered && s.Rejection == ""
	})
	if got := h.tc.Members(); !slices.Equal(got, []string{externalHost}) {
		t.Errorf("tailnet members %v, want %s", got, externalHost)
	}
}

// setTags replaces the ExternalTailnet's ACL tags, as the platform does.
func (h *externalHarness) setTags(tags ...string) {
	h.t.Helper()
	ctx := context.Background()
	h.eventually("the tags updated", func() bool {
		var et galacticv1alpha1.ExternalTailnet
		if err := h.c.Get(ctx, client.ObjectKeyFromObject(h.et), &et); err != nil {
			h.t.Fatal(err)
		}
		et.Spec.Tags = tags
		err := h.c.Update(ctx, &et)
		if err != nil && !apierrors.IsConflict(err) {
			h.t.Fatal(err)
		}
		return err == nil
	})
}

// TestExternalTagsChange: a node's ACL tags are fixed when it registers,
// so changing the ExternalTailnet's tags registers a running engine again
// with the new tags, and retries a registration the tailnet refused even
// though the key copy is unchanged.
func TestExternalTagsChange(t *testing.T) {
	t.Run("running", func(t *testing.T) {
		h := startExternal(t, externalOptions{key: validKey})
		h.program()
		h.waitReport("the instance registered", func(s galacticv1alpha1.ExternalTailnetReportSpec) bool {
			return s.Registered
		})
		if got, _ := h.tc.Tags(externalHost); !slices.Equal(got, []string{externalTag}) {
			t.Fatalf("node tags %v, want %s", got, externalTag)
		}

		h.setTags(otherTag)
		h.eventually("the engine registered again with the new tag", func() bool {
			starts := h.starts()
			if len(starts) < 2 || !slices.Equal(starts[len(starts)-1].Tags, []string{otherTag}) {
				return false
			}
			got, ok := h.tc.Tags(externalHost)
			return ok && slices.Equal(got, []string{otherTag})
		})
		// The report the first engine wrote still says Registered, so wait
		// for the second engine to finish starting before checking it.
		h.eventually("the second engine finished starting", func() bool {
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.started == 2
		})
		h.waitReport("the instance registered with the new tag", func(s galacticv1alpha1.ExternalTailnetReportSpec) bool {
			return s.Registered
		})
		h.mu.Lock()
		logouts := h.logouts
		h.mu.Unlock()
		if logouts != 1 {
			t.Errorf("%d logouts, want 1: the old node must leave the tailnet", logouts)
		}
		if got := h.tc.Members(); !slices.Equal(got, []string{externalHost}) {
			t.Errorf("tailnet members %v, want one %s", got, externalHost)
		}
	})

	t.Run("rejected", func(t *testing.T) {
		h := startExternal(t, externalOptions{key: unknownKey})
		h.program()
		h.waitReport("the key rejected", func(s galacticv1alpha1.ExternalTailnetReportSpec) bool {
			return s.Rejection == galacticv1alpha1.ExternalTailnetReportCredentialsRejected
		})
		tries := len(h.starts())
		quiet()
		if got := len(h.starts()); got != tries {
			t.Fatalf("%d engine starts with the same key and tags, want %d", got, tries)
		}

		h.setTags(otherTag)
		h.eventually("a registration with the new tag", func() bool {
			starts := h.starts()
			return len(starts) > tries && slices.Equal(starts[len(starts)-1].Tags, []string{otherTag})
		})
	})
}

// TestExternalServiceDeleted: deleting the EdgeService logs the engine out
// and stops it, which takes its node off the tailnet, and deletes the
// instance's attachment and report.
func TestExternalServiceDeleted(t *testing.T) {
	h := startExternal(t, externalOptions{key: validKey})
	h.program()
	h.waitReport("the instance registered", func(s galacticv1alpha1.ExternalTailnetReportSpec) bool {
		return s.Registered
	})

	ctx := context.Background()
	if err := h.c.Delete(ctx, h.svc); err != nil {
		t.Fatal(err)
	}
	h.eventually("the node off the tailnet", func() bool { return len(h.tc.Members()) == 0 })
	h.eventually("the report deleted", func() bool {
		_, err := h.report()
		return apierrors.IsNotFound(err)
	})
	h.eventually("the attachment deleted", func() bool {
		var att galacticv1alpha1.EdgeAttachment
		return apierrors.IsNotFound(h.c.Get(ctx, client.ObjectKey{Namespace: podNS, Name: h.attachmentName()}, &att))
	})
	h.mu.Lock()
	logouts := h.logouts
	h.mu.Unlock()
	if logouts != 1 {
		t.Errorf("%d logouts, want 1", logouts)
	}
}

// TestExternalOwnerMismatch: an instance never registers with a key whose
// ExternalTailnet is not its EdgeService's owner.
func TestExternalOwnerMismatch(t *testing.T) {
	t.Run("service controlled by another ExternalTailnet", func(t *testing.T) {
		h := startExternal(t, externalOptions{key: validKey, ownerUID: "other-external-tailnet"})
		quiet()
		if n := len(h.starts()); n != 0 {
			t.Errorf("%d engine starts", n)
		}
		if got := h.tc.Members(); len(got) != 0 {
			t.Errorf("tailnet members %v", got)
		}
		var att galacticv1alpha1.EdgeAttachment
		err := h.c.Get(context.Background(), client.ObjectKey{Namespace: podNS, Name: h.attachmentName()}, &att)
		if !apierrors.IsNotFound(err) {
			t.Errorf("attachment requested for a service whose owner does not match: %v", err)
		}
	})

	t.Run("key copy of another ExternalTailnet", func(t *testing.T) {
		h := startExternal(t, externalOptions{key: validKey, keyUID: "other-external-tailnet"})
		h.waitReport("no key", func(s galacticv1alpha1.ExternalTailnetReportSpec) bool {
			return !s.Registered && s.Rejection == galacticv1alpha1.ExternalTailnetReportAuthKeyNotFound
		})
		quiet()
		if n := len(h.starts()); n != 0 {
			t.Errorf("%d engine starts", n)
		}
		if got := h.tc.Members(); len(got) != 0 {
			t.Errorf("tailnet members %v", got)
		}
	})
}
