// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
	"go.datum.net/galactic/internal/plumbing/ebpf/tenantsrcmap"
	"go.datum.net/galactic/internal/tenantsrc"
)

// The real rule holder, built by newTenantRuleHolder, is fed by the runner's
// kick: a rule that appears makes a source-check pass run and the attachment it
// names read as a rule holder. Passing followRules an empty callback leaves the
// attachment unmarked, because nothing runs the pass.
func TestARuleChangeRunsAPassThroughTheRealHolderWiring(t *testing.T) {
	origW, origH, origT, origC, origR := startAdvertisementWatchFn, tenantSrcNewRuleHolderFn,
		tenantSrcTableFn, newRuleCacheFn, newRestConfigFn
	origL, origS, origD := tenantSrcListLinks, tenantSrcLinkSubscribe, tenantSrcResubscribeDelay
	t.Cleanup(func() {
		startAdvertisementWatchFn, tenantSrcNewRuleHolderFn, tenantSrcTableFn = origW, origH, origT
		newRuleCacheFn, newRestConfigFn = origC, origR
		tenantSrcListLinks, tenantSrcLinkSubscribe, tenantSrcResubscribeDelay = origL, origS, origD
	})
	startAdvertisementWatchFn = func(context.Context, string, func()) (advertisementReader, error) {
		return newAdvReader(t, true, tsAdvertisement("hd", nil, tsBlockA)), nil
	}
	filter, _ := tenantsrcmap.NewFake()
	tenantSrcTableFn = func(*prog.UsidObjects) tenantsrc.Table { return filter }
	tenantSrcListLinks = func() ([]netlink.Link, error) {
		return []netlink.Link{vrfLink(5), hostLink("hd", 10, 5)}, nil
	}
	tenantSrcLinkSubscribe = func(chan<- netlink.LinkUpdate, <-chan struct{}, netlink.LinkSubscribeOptions) error {
		return errors.New("no netlink in a test")
	}
	tenantSrcResubscribeDelay = time.Hour

	// The real holder reads from a stub cache holding the attachment and, later,
	// a rule for it.
	reader := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		attachmentNamed("nic-1", "vpc-a", tsVPC, "hd"),
	).Build()
	sc := &stubCache{reader: reader}
	newRestConfigFn = func() (*rest.Config, error) { return &rest.Config{}, nil }
	newRuleCacheFn = func(*rest.Config, cache.Options) (cache.Cache, error) { return sc, nil }
	tenantSrcNewRuleHolderFn = newTenantRuleHolder

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	st := tenantSrcStateWithDatapath(fake.NewClientBuilder().WithScheme(scheme).Build())
	if err := startTenantSrc(ctx, st, tenantsrc.Settings{Mode: tenantsrcmap.ModeOff},
		(&statusRecorder{}).register); err != nil {
		t.Fatal(err)
	}

	holds := func() (held, seen bool) {
		for _, a := range st.tenantSrc.rec.Snapshot().Attachments {
			if a.VPCAttachment == "hd" {
				return a.HoldsRule, true
			}
		}
		return false, false
	}
	await := func(what string, want bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if held, seen := holds(); seen && held == want {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("%s: the pass did not run (holds rule = %v wanted)", what, want)
	}
	await("with no rule", false)

	if err := reader.Create(ctx, exitRuleFor("r1", "vpc-a", "nic-1")); err != nil {
		t.Fatal(err)
	}
	sc.fire()
	await("after a rule appeared", true)
}
