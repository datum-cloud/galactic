// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/crdnames"
	"go.datum.net/galactic/internal/plumbing/ebpf/metrics"
	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
	"go.datum.net/galactic/internal/plumbing/ebpf/tenantsrcmap"
	"go.datum.net/galactic/internal/plumbing/intf"
	"go.datum.net/galactic/internal/tenantsrc"
)

const (
	tsNamespace = "galactic-system"
	tsNode      = "node-a"
	tsVPC       = "7vpcA"
	tsBlockA    = "fd20:0:7:a::/96"
	tsBlockB    = "fd20:0:7:b::/96"
)

type fakeAdvReader struct {
	client.Client
	synced bool
}

func (f *fakeAdvReader) Synced() bool      { return f.synced }
func (f *fakeAdvReader) namespace() string { return tsNamespace }

func tsAdvertisement(
	vpcAttachment string, annotations map[string]string, prefixes ...string,
) *bgpv1alpha1.BGPAdvertisement {
	adv := &bgpv1alpha1.BGPAdvertisement{ObjectMeta: metav1.ObjectMeta{
		Name:        crdnames.BGPAdvertisementName(tsVPC, vpcAttachment, tsNode),
		Namespace:   tsNamespace,
		Annotations: annotations,
	}}
	for _, p := range prefixes {
		adv.Spec.Prefixes = append(adv.Spec.Prefixes, bgpv1alpha1.Prefix(p))
	}
	return adv
}

func hostLink(vpcAttachment string, index, master int) netlink.Link {
	return &netlink.Veth{LinkAttrs: netlink.LinkAttrs{
		Name: intf.GenerateInterfaceNameHost(tsVPC, vpcAttachment), Index: index, MasterIndex: master,
	}}
}

func vrfLink() netlink.Link {
	return &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "vrf0", Index: 5}, Table: 100}
}

func newAdvReader(t *testing.T, synced bool, objs ...client.Object) *fakeAdvReader {
	t.Helper()
	return &fakeAdvReader{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build(), synced: synced}
}

func TestTenantAttachmentSource(t *testing.T) {
	reader := newAdvReader(t, true,
		tsAdvertisement("pl", nil, tsBlockA, "192.0.2.7/32"),
		tsAdvertisement("tap", map[string]string{crdnames.AnnotationNoAddressing: crdnames.AnnotationNoAddressingValue}),
		tsAdvertisement("two", nil, tsBlockA, "fd20:0:7:b::/96"),
		tsAdvertisement("v4", nil, "192.0.2.9/32"),
	)
	src := &tenantAttachmentSource{reader: reader, nodeName: tsNode, listLinks: func() ([]netlink.Link, error) {
		return []netlink.Link{
			vrfLink(),
			hostLink("pl", 10, 5), hostLink("tap", 11, 5), hostLink("two", 12, 5), hostLink("v4", 13, 5),
			hostLink("na", 14, 5),
			hostLink("ml", 15, 0),
			&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "wan0", Index: 2, MasterIndex: 5}},
		}, nil
	}}
	got, err := src.Attachments(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]tenantsrc.Attachment{}
	for _, a := range got {
		byName[a.VPCAttachment] = a
	}
	if len(byName) != 5 {
		t.Fatalf("attachments = %+v, want the five enslaved host interfaces", got)
	}
	if a := byName["pl"]; a.HostIfindex != 10 || len(a.IPv6Blocks) != 1 ||
		a.IPv6Blocks[0] != netip.MustParsePrefix(tsBlockA) || a.SelfManaged {
		t.Errorf("plain = %+v, want one IPv6 block and the IPv4 prefix ignored", a)
	}
	if a := byName["tap"]; !a.SelfManaged || len(a.IPv6Blocks) != 0 {
		t.Errorf("tap = %+v, want a self-managed guest with no block", a)
	}
	if a := byName["two"]; len(a.IPv6Blocks) != 2 {
		t.Errorf("twoblocks = %+v, want both blocks reported", a)
	}
	if a := byName["v4"]; len(a.IPv6Blocks) != 0 || a.SelfManaged {
		t.Errorf("v4only = %+v", a)
	}
	if a := byName["na"]; len(a.IPv6Blocks) != 0 || a.SelfManaged {
		t.Errorf("an attachment whose advertisement is not written yet = %+v, want no block and not self-managed", a)
	}
}

func TestTenantAttachmentSourceWarnsOnceAboutAnUnparsablePrefix(t *testing.T) {
	reader := newAdvReader(t, true, tsAdvertisement("pl", nil, tsBlockA, "not-a-prefix"))
	src := &tenantAttachmentSource{reader: reader, nodeName: tsNode, listLinks: func() ([]netlink.Link, error) {
		return []netlink.Link{vrfLink(), hostLink("pl", 10, 5)}, nil
	}}
	for range 3 {
		got, err := src.Attachments(context.Background())
		if err != nil || len(got) != 1 || len(got[0].IPv6Blocks) != 1 {
			t.Fatalf("Attachments = %+v, %v; want the readable block kept", got, err)
		}
	}
	if len(src.warned) != 1 {
		t.Errorf("warned = %v, want the one bad prefix remembered once", src.warned)
	}
}

func TestTenantAttachmentSourceWaitsForTheCache(t *testing.T) {
	src := &tenantAttachmentSource{reader: newAdvReader(t, false), nodeName: tsNode,
		listLinks: func() ([]netlink.Link, error) { t.Error("listed links before the cache synced"); return nil, nil }}
	if _, err := src.Attachments(context.Background()); err == nil {
		t.Fatal("Attachments succeeded before the cache synced, which would read every block as missing")
	}
}

func TestAdvertisementPublisherMarksEligibility(t *testing.T) {
	reader := newAdvReader(t, true,
		tsAdvertisement("ok", nil, tsBlockA),
		tsAdvertisement("tap", map[string]string{crdnames.AnnotationNoAddressing: crdnames.AnnotationNoAddressingValue}),
		tsAdvertisement("was-ineligible", map[string]string{
			crdnames.AnnotationSourceCheckEligible: "false", crdnames.AnnotationSourceCheckReason: "no_ipv6_block",
		}, tsBlockA),
	)
	pub := &advertisementPublisher{reader: reader, writer: reader.Client, nodeName: tsNode}
	statuses := []tenantsrc.AttachmentStatus{
		{VPC: tsVPC, VPCAttachment: "ok", Eligibility: tenantsrc.Eligibility{Eligible: true}},
		{VPC: tsVPC, VPCAttachment: "tap", Eligibility: tenantsrc.Eligibility{Reason: tenantsrc.ReasonSelfManagedAddresses}},
		{VPC: tsVPC, VPCAttachment: "was-ineligible", Eligibility: tenantsrc.Eligibility{Eligible: true}},
		{VPC: tsVPC, VPCAttachment: "gone", Eligibility: tenantsrc.Eligibility{Eligible: true}},
	}
	if err := pub.Publish(context.Background(), statuses); err != nil {
		t.Fatal(err)
	}

	read := func(name string) map[string]string {
		var adv bgpv1alpha1.BGPAdvertisement
		key := types.NamespacedName{Namespace: tsNamespace, Name: crdnames.BGPAdvertisementName(tsVPC, name, tsNode)}
		if err := reader.Get(context.Background(), key, &adv); err != nil {
			t.Fatal(err)
		}
		return adv.Annotations
	}
	a := read("ok")
	if a[crdnames.AnnotationSourceCheckEligible] != "true" || a[crdnames.AnnotationSourceCheckReason] != "" {
		t.Errorf("ok annotations = %v", a)
	}
	a = read("tap")
	if a[crdnames.AnnotationSourceCheckEligible] != "false" ||
		a[crdnames.AnnotationSourceCheckReason] != "self_managed_addresses" ||
		a[crdnames.AnnotationNoAddressing] != crdnames.AnnotationNoAddressingValue {
		t.Errorf("tap annotations = %v, want ineligible with its reason and the existing annotation kept", a)
	}
	if a := read("was-ineligible"); a[crdnames.AnnotationSourceCheckEligible] != "true" {
		t.Errorf("was-ineligible annotations = %v, want eligible", a)
	} else if _, ok := a[crdnames.AnnotationSourceCheckReason]; ok {
		t.Errorf("was-ineligible kept its stale reason: %v", a)
	}
}

type countingWriter struct {
	client.Client
	patches atomic.Int32
}

func (c *countingWriter) Patch(
	ctx context.Context, obj client.Object, p client.Patch, opts ...client.PatchOption,
) error {
	c.patches.Add(1)
	return c.Client.Patch(ctx, obj, p, opts...)
}

func TestAdvertisementPublisherWritesOnlyChanges(t *testing.T) {
	reader := newAdvReader(t, true, tsAdvertisement("ok", nil, tsBlockA))
	w := &countingWriter{Client: reader.Client}
	pub := &advertisementPublisher{reader: reader, writer: w, nodeName: tsNode}
	st := []tenantsrc.AttachmentStatus{
		{VPC: tsVPC, VPCAttachment: "ok", Eligibility: tenantsrc.Eligibility{Eligible: true}},
	}
	for range 3 {
		if err := pub.Publish(context.Background(), st); err != nil {
			t.Fatal(err)
		}
	}
	if n := w.patches.Load(); n != 1 {
		t.Errorf("patches = %d, want 1: an unchanged status must not write again, or each write's event would loop", n)
	}
}

func TestLoadTenantSrcSettingsRefusesAnUnknownMode(t *testing.T) {
	t.Setenv(config.EnvCNITenantSourceCheck, "enforcing")
	if _, err := loadTenantSrcSettings(); err == nil {
		t.Fatal("an unknown mode was accepted")
	}
	t.Setenv(config.EnvCNITenantSourceCheck, "")
	if s, err := loadTenantSrcSettings(); err != nil || s.Mode != tenantsrcmap.ModeOff {
		t.Errorf("unset setting = %+v, %v; want mode off", s, err)
	}
	t.Setenv(config.EnvCNITenantSourceCheck, "audit")
	if s, err := loadTenantSrcSettings(); err != nil || s.Mode != tenantsrcmap.ModeAudit {
		t.Errorf("audit = %+v, %v", s, err)
	}
}

func linkUp(msgType uint16, index int32, name string, master int) netlink.LinkUpdate {
	return netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Index: index}},
		Header:    unix.NlMsghdr{Type: msgType},
		Link:      &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name, Index: int(index), MasterIndex: master}},
	}
}

func TestTenantSrcLinkChanged(t *testing.T) {
	host := intf.GenerateInterfaceNameHost(tsVPC, "a1")
	masters := map[int32]int{}
	steps := []struct {
		name   string
		update netlink.LinkUpdate
		want   bool
	}{
		{"new attachment interface", linkUp(unix.RTM_NEWLINK, 7, host, 0), true},
		{"attribute change only", linkUp(unix.RTM_NEWLINK, 7, host, 0), false},
		{"enslaved to the VRF", linkUp(unix.RTM_NEWLINK, 7, host, 5), true},
		{"attribute change again", linkUp(unix.RTM_NEWLINK, 7, host, 5), false},
		{"unrelated interface", linkUp(unix.RTM_NEWLINK, 8, "wan0", 0), false},
		{"unrelated interface removed", linkUp(unix.RTM_DELLINK, 8, "wan0", 0), false},
		{"attachment interface removed", linkUp(unix.RTM_DELLINK, 7, host, 5), true},
		{"removal seen twice", linkUp(unix.RTM_DELLINK, 7, host, 5), false},
		{"update without a link", netlink.LinkUpdate{}, false},
	}
	for _, s := range steps {
		if got := tenantSrcLinkChanged(masters, s.update); got != s.want {
			t.Errorf("%s: changed = %v, want %v", s.name, got, s.want)
		}
	}
}

func TestWatchTenantSrcLinksKicksOnAttachmentLinks(t *testing.T) {
	updates := make(chan netlink.LinkUpdate, 4)
	orig := tenantSrcLinkSubscribe
	t.Cleanup(func() { tenantSrcLinkSubscribe = orig })
	tenantSrcLinkSubscribe = func(
		ch chan<- netlink.LinkUpdate, done <-chan struct{}, _ netlink.LinkSubscribeOptions,
	) error {
		go func() {
			for {
				select {
				case u := <-updates:
					ch <- u
				case <-done:
					return
				}
			}
		}()
		return nil
	}

	kicks := make(chan struct{}, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go watchTenantSrcLinksOnce(ctx, func() { kicks <- struct{}{} }, tenantSrcLinkSubscribe) //nolint:errcheck // a test

	updates <- linkUp(unix.RTM_NEWLINK, 8, "wan0", 0)
	select {
	case <-kicks:
		t.Fatal("an unrelated interface kicked a pass")
	case <-time.After(50 * time.Millisecond):
	}
	updates <- linkUp(unix.RTM_NEWLINK, 7, intf.GenerateInterfaceNameHost(tsVPC, "a1"), 5)
	select {
	case <-kicks:
	case <-time.After(2 * time.Second):
		t.Fatal("an attachment interface did not kick a pass")
	}
}

type countingRecSource struct {
	mu    sync.Mutex
	calls int
	fail  int
}

func (c *countingRecSource) Attachments(context.Context) ([]tenantsrc.Attachment, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	if c.calls <= c.fail {
		return nil, errors.New("not ready")
	}
	return nil, nil
}

func (c *countingRecSource) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

func newTestRunner(t *testing.T, src tenantsrc.Source) *tenantSrcRunner {
	t.Helper()
	filter, _ := tenantsrcmap.NewFake()
	rec, err := tenantsrc.New(tenantsrc.Options{Table: filter, Source: src})
	if err != nil {
		t.Fatal(err)
	}
	r := newTenantSrcRunner()
	r.rec = rec
	return r
}

func setTenantSrcPacing(t *testing.T, debounce, retryInitial, retryMax time.Duration) {
	t.Helper()
	d, i, m := tenantSrcDebounce, tenantSrcRetryInitial, tenantSrcRetryMax
	t.Cleanup(func() { tenantSrcDebounce, tenantSrcRetryInitial, tenantSrcRetryMax = d, i, m })
	tenantSrcDebounce, tenantSrcRetryInitial, tenantSrcRetryMax = debounce, retryInitial, retryMax
}

// waitStable waits until src.count has not changed for quiet, and returns it.
func waitStable(t *testing.T, src *countingRecSource, quiet time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	last, since := src.count(), time.Now()
	for time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		if n := src.count(); n != last {
			last, since = n, time.Now()
		} else if time.Since(since) >= quiet {
			return n
		}
	}
	t.Fatal("pass count never settled")
	return 0
}

func TestTenantSrcRunnerCoalescesABurstIntoOnePass(t *testing.T) {
	// The debounce far outlasts the burst, even on a loaded runner.
	setTenantSrcPacing(t, 500*time.Millisecond, time.Second, time.Second)
	src := &countingRecSource{}
	r := newTestRunner(t, src)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.run(ctx)

	for range 20 {
		r.kick()
	}
	if n := waitStable(t, src, 900*time.Millisecond); n != 1 {
		t.Errorf("passes after a burst of 20 events = %d, want 1", n)
	}
	r.kick()
	if n := waitStable(t, src, 900*time.Millisecond); n != 2 {
		t.Errorf("passes after a later event = %d, want 2", n)
	}
}

func TestTenantSrcRunnerRetriesAFailedPass(t *testing.T) {
	setTenantSrcPacing(t, 10*time.Millisecond, 10*time.Millisecond, 40*time.Millisecond)
	src := &countingRecSource{fail: 2}
	r := newTestRunner(t, src)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.run(ctx)

	r.kick()
	// Two failures are retried without a new event, and the retries stop once
	// a pass succeeds: the count settles instead of growing.
	n := waitStable(t, src, 500*time.Millisecond)
	if n < 3 {
		t.Fatalf("passes = %d, want at least 3: two failures, then a success", n)
	}
	if n > 6 {
		t.Errorf("passes = %d after recovery, want the retries to stop soon after the first success", n)
	}
}

type staticRecSource []tenantsrc.Attachment

func (s staticRecSource) Attachments(context.Context) ([]tenantsrc.Attachment, error) {
	return []tenantsrc.Attachment(s), nil
}

// A row removed from the live map is reported by no event. The runner must
// notice that a row its last pass wrote is gone and run a pass, instead of
// leaving the attachment's advertisement marked enforced until the GC tick.
func TestTenantSrcRunnerRestoresALostRowWithoutAnEvent(t *testing.T) {
	setTenantSrcPacing(t, 10*time.Millisecond, 10*time.Millisecond, 40*time.Millisecond)
	origProbe := tenantSrcProbeInterval
	t.Cleanup(func() { tenantSrcProbeInterval = origProbe })
	tenantSrcProbeInterval = 20 * time.Millisecond

	filter, _ := tenantsrcmap.NewFake()
	src := staticRecSource{{
		VPC: tsVPC, VPCAttachment: "a1", HostIfindex: 10,
		IPv6Blocks: []netip.Prefix{netip.MustParsePrefix(tsBlockA)},
	}}
	rec, err := tenantsrc.New(tenantsrc.Options{Table: filter, Source: src})
	if err != nil {
		t.Fatal(err)
	}
	r := newTenantSrcRunner()
	r.rec = rec
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.run(ctx)
	r.kick()

	hasRow := func() bool {
		rows, err := filter.ListBlocks()
		if err != nil {
			t.Fatal(err)
		}
		_, ok := rows[10]
		return ok
	}
	waitFor := func(what string) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for !hasRow() {
			if time.Now().After(deadline) {
				t.Fatal(what)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitFor("the first pass never wrote the row")

	if err := filter.DeleteBlock(10); err != nil {
		t.Fatal(err)
	}
	waitFor("the row was not restored after it was lost, so its advertisement stays marked enforced")
}

// failableRecSource lists one attachment until failing is set, then errors.
type failableRecSource struct {
	list    staticRecSource
	failing atomic.Bool
	calls   atomic.Int64
}

func (f *failableRecSource) Attachments(ctx context.Context) ([]tenantsrc.Attachment, error) {
	f.calls.Add(1)
	if f.failing.Load() {
		return nil, errors.New("not ready")
	}
	return f.list.Attachments(ctx)
}

// While a lost row cannot be restored because every pass fails, the probe must
// not defeat the retry backoff: one retry is pending at a time, and the probe
// leaves the kicking to it.
func TestTenantSrcRunnerProbeDoesNotDefeatTheRetryBackoff(t *testing.T) {
	setTenantSrcPacing(t, 5*time.Millisecond, 100*time.Millisecond, 400*time.Millisecond)
	origProbe := tenantSrcProbeInterval
	t.Cleanup(func() { tenantSrcProbeInterval = origProbe })
	tenantSrcProbeInterval = 10 * time.Millisecond

	filter, _ := tenantsrcmap.NewFake()
	src := &failableRecSource{list: staticRecSource{{
		VPC: tsVPC, VPCAttachment: "a1", HostIfindex: 10,
		IPv6Blocks: []netip.Prefix{netip.MustParsePrefix(tsBlockA)},
	}}}
	rec, err := tenantsrc.New(tenantsrc.Options{Table: filter, Source: src})
	if err != nil {
		t.Fatal(err)
	}
	r := newTenantSrcRunner()
	r.rec = rec
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.run(ctx)
	r.kick()

	deadline := time.Now().Add(2 * time.Second)
	for {
		if rows, err := filter.ListBlocks(); err != nil {
			t.Fatal(err)
		} else if _, ok := rows[10]; ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the first pass never wrote the row")
		}
		time.Sleep(5 * time.Millisecond)
	}

	src.failing.Store(true)
	if err := filter.DeleteBlock(10); err != nil {
		t.Fatal(err)
	}
	before := src.calls.Load()
	time.Sleep(2 * time.Second)
	// Retries after 100, 200, 400 ms and then every 400 ms is about 8 passes in
	// 2 s. A probe kicking every 10 ms on top of them runs over 100.
	if n := src.calls.Load() - before; n > 20 {
		t.Errorf("%d passes in 2 s with a lost row and a failing pass, want the retry backoff to hold", n)
	}
}

func TestTenantSrcRunnerNilKickIsSafe(t *testing.T) {
	var r *tenantSrcRunner
	r.kick()
}

type statusRecorder struct{ got []metrics.TenantSrcStatus }

func (r *statusRecorder) register(s metrics.TenantSrcStatus) { r.got = append(r.got, s) }

func tenantSrcStateWithDatapath(k8s client.Client) *ebpfDatapathState {
	return &ebpfDatapathState{objs: &prog.UsidObjects{}, k8sClient: k8s, namespace: tsNamespace, nodeName: tsNode}
}

func TestStartTenantSrcFailsClosedWhenItCannotRun(t *testing.T) {
	failingWatch := func(context.Context, string, func()) (advertisementReader, error) {
		return nil, errors.New("no rest config")
	}
	orig := startAdvertisementWatchFn
	t.Cleanup(func() { startAdvertisementWatchFn = orig })
	startAdvertisementWatchFn = failingWatch

	withClient := fake.NewClientBuilder().WithScheme(scheme).Build()
	for _, mode := range []tenantsrcmap.Mode{tenantsrcmap.ModeAudit, tenantsrcmap.ModeEnforce} {
		settings := tenantsrc.Settings{Mode: mode}

		rec := &statusRecorder{}
		err := startTenantSrc(context.Background(), tenantSrcStateWithDatapath(nil), settings, rec.register)
		if err == nil {
			t.Errorf("mode %s: no Kubernetes client was accepted, which would forward every workload unchecked", mode)
		}
		if len(rec.got) != 0 {
			t.Errorf("mode %s: registered a status for a daemon that is stopping", mode)
		}

		err = startTenantSrc(context.Background(), tenantSrcStateWithDatapath(withClient), settings, rec.register)
		if err == nil {
			t.Errorf("mode %s: a watch that could not start was accepted", mode)
		}
	}
}

func TestStartTenantSrcWithModeOffOnlyLogsAndReportsNotRunning(t *testing.T) {
	orig := startAdvertisementWatchFn
	t.Cleanup(func() { startAdvertisementWatchFn = orig })
	startAdvertisementWatchFn = func(context.Context, string, func()) (advertisementReader, error) {
		return nil, errors.New("no rest config")
	}
	settings := tenantsrc.Settings{Mode: tenantsrcmap.ModeOff}
	withClient := fake.NewClientBuilder().WithScheme(scheme).Build()

	for name, k8s := range map[string]client.Client{"no client": nil, "watch fails": withClient} {
		rec := &statusRecorder{}
		st := tenantSrcStateWithDatapath(k8s)
		if err := startTenantSrc(context.Background(), st, settings, rec.register); err != nil {
			t.Errorf("%s: mode off must not stop the daemon: %v", name, err)
		}
		if st.tenantSrc != nil {
			t.Errorf("%s: a runner was set for a check that is not running", name)
		}
		if len(rec.got) != 1 {
			t.Fatalf("%s: registered %d statuses, want 1 so the mode is still reported", name, len(rec.got))
		}
		if snap := rec.got[0].Snapshot(); snap.Running || snap.Mode != tenantsrcmap.ModeOff {
			t.Errorf("%s: snapshot = %+v, want configured and not running", name, snap)
		}
	}
}

func TestStartTenantSrcWithoutADatapathDoesNothing(t *testing.T) {
	rec := &statusRecorder{}
	enforce := tenantsrc.Settings{Mode: tenantsrcmap.ModeEnforce}
	err := startTenantSrc(context.Background(), &ebpfDatapathState{}, enforce, rec.register)
	if err != nil || len(rec.got) != 0 {
		t.Errorf("a test fake with no datapath: err = %v, registered %d", err, len(rec.got))
	}
}

func TestAdvertisementPublisherMarksEnforcement(t *testing.T) {
	reader := newAdvReader(t, true,
		tsAdvertisement("on", nil, tsBlockA),
		tsAdvertisement("lapsed", map[string]string{
			crdnames.AnnotationSourceCheckEligible: crdnames.AnnotationSourceCheckEnforcedValue,
		}, tsBlockA),
		tsAdvertisement("old", nil, tsBlockA),
	)
	pub := &advertisementPublisher{reader: reader, writer: reader.Client, nodeName: tsNode}
	eligible := tenantsrc.Eligibility{Eligible: true}
	statuses := []tenantsrc.AttachmentStatus{
		{VPC: tsVPC, VPCAttachment: "on", Eligibility: eligible, Enforced: true},
		{VPC: tsVPC, VPCAttachment: "lapsed", Eligibility: eligible},
		{VPC: tsVPC, VPCAttachment: "old", Eligibility: eligible},
	}
	if err := pub.Publish(context.Background(), statuses); err != nil {
		t.Fatal(err)
	}
	enforced := func(name string) string {
		var adv bgpv1alpha1.BGPAdvertisement
		key := types.NamespacedName{Namespace: tsNamespace, Name: crdnames.BGPAdvertisementName(tsVPC, name, tsNode)}
		if err := reader.Get(context.Background(), key, &adv); err != nil {
			t.Fatal(err)
		}
		return adv.Annotations[crdnames.AnnotationSourceCheckEligible]
	}
	if got := enforced("on"); got != crdnames.AnnotationSourceCheckEnforcedValue {
		t.Errorf("enforced attachment reads %q", got)
	}
	// Enforcement shares the eligible annotation: an older galactic-cni writes
	// "true" over the mark on its first pass after a rollback, so it cannot
	// outlive the version that keeps it true.
	if got := enforced("lapsed"); got != crdnames.AnnotationSourceCheckEligibleValue {
		t.Errorf("an attachment no longer enforced reads %q, want plain eligible", got)
	}
	if got := enforced("old"); got != crdnames.AnnotationSourceCheckEligibleValue {
		t.Errorf("an attachment that was never enforced reads %q", got)
	}
}

// An older galactic-cni knows two values of the eligible annotation and rewrites
// any other. It must find the enforced mark foreign and write "true" over it, or
// a rollback would leave attachments reading enforced with rows that are not.
func TestAnOlderVersionOverwritesTheEnforcedMark(t *testing.T) {
	if crdnames.AnnotationSourceCheckEnforcedValue == crdnames.AnnotationSourceCheckEligibleValue ||
		crdnames.AnnotationSourceCheckEnforcedValue == crdnames.AnnotationSourceCheckIneligibleValue {
		t.Fatal("the enforced mark must differ from the two values an older galactic-cni writes")
	}
}

// The rule holder reaches the reconciler: a rule holder's row is written with
// the enforce flag. Dropping the holder from the options fails this.
func TestTenantSrcOptionsCarryTheRuleHolder(t *testing.T) {
	rules := &staticRules{held: map[ruleAttachmentKey]struct{}{{"v1", "a1"}: {}}}
	reader := newAdvReader(t, true)
	st := &ebpfDatapathState{nodeName: tsNode, namespace: tsNamespace, k8sClient: reader.Client}
	filter, _ := tenantsrcmap.NewFake()
	opts := tenantSrcOptions(tenantsrc.Settings{Mode: tenantsrcmap.ModeOff}, filter, reader, st, rules)
	if opts.Rules != tenantsrc.RuleHolder(rules) {
		t.Fatalf("Rules = %v, want the holder passed in", opts.Rules)
	}
	if opts.Publisher == nil || opts.Source == nil {
		t.Fatalf("options = %+v", opts)
	}
}

type staticRules struct {
	held map[ruleAttachmentKey]struct{}
}

func (s *staticRules) HoldsRule(vpc, att string) bool {
	_, ok := s.held[ruleAttachmentKey{vpc, att}]
	return ok
}

// startTenantSrc takes the rule holder from tenantSrcNewRuleHolderFn and hands
// the runner's kick to it, so a rule change runs a pass.
func TestStartTenantSrcWiresTheRuleHolderToTheRunner(t *testing.T) {
	origW, origH := startAdvertisementWatchFn, tenantSrcNewRuleHolderFn
	t.Cleanup(func() { startAdvertisementWatchFn, tenantSrcNewRuleHolderFn = origW, origH })
	startAdvertisementWatchFn = func(context.Context, string, func()) (advertisementReader, error) {
		return newAdvReader(t, true), nil
	}
	var asked bool
	tenantSrcNewRuleHolderFn = func(context.Context, string, func()) (tenantsrc.RuleHolder, error) {
		asked = true
		return nil, errors.New("no cluster")
	}
	st := tenantSrcStateWithDatapath(fake.NewClientBuilder().WithScheme(scheme).Build())
	err := startTenantSrc(context.Background(), st,
		tenantsrc.Settings{Mode: tenantsrcmap.ModeEnforce}, (&statusRecorder{}).register)
	if !asked {
		t.Fatal("startTenantSrc did not ask for the rule holder")
	}
	if err == nil {
		t.Error("a rule holder that could not start was accepted in enforce mode")
	}
}

func (s *staticRules) HoldsRuleVPC(vpc string) bool {
	_, ok := s.held[ruleAttachmentKey{vpc: vpc}]
	return ok
}

// startTenantSrc hands the holder it got to the reconciler. The check runs a
// pass on a fake table and reports what it saw: an attachment the holder names
// is a rule holder, and its VPC is a rule VPC. Passing tenantsrc.NoRules{}, or
// no holder, reads as neither.
func TestStartTenantSrcGivesTheReconcilerTheRuleHolder(t *testing.T) {
	origW, origH, origT := startAdvertisementWatchFn, tenantSrcNewRuleHolderFn, tenantSrcTableFn
	origL, origS, origD := tenantSrcListLinks, tenantSrcLinkSubscribe, tenantSrcResubscribeDelay
	t.Cleanup(func() {
		startAdvertisementWatchFn, tenantSrcNewRuleHolderFn, tenantSrcTableFn = origW, origH, origT
		tenantSrcListLinks, tenantSrcLinkSubscribe, tenantSrcResubscribeDelay = origL, origS, origD
	})
	startAdvertisementWatchFn = func(context.Context, string, func()) (advertisementReader, error) {
		return newAdvReader(t, true, tsAdvertisement("hd", nil, tsBlockA), tsAdvertisement("pr", nil, tsBlockB)), nil
	}
	rules := &staticRules{held: map[ruleAttachmentKey]struct{}{{tsVPC, "hd"}: {}, {vpc: tsVPC}: {}}}
	tenantSrcNewRuleHolderFn = func(context.Context, string, func()) (tenantsrc.RuleHolder, error) { return rules, nil }
	filter, _ := tenantsrcmap.NewFake()
	tenantSrcTableFn = func(*prog.UsidObjects) tenantsrc.Table { return filter }
	tenantSrcListLinks = func() ([]netlink.Link, error) {
		return []netlink.Link{vrfLink(), hostLink("hd", 10, 5), hostLink("pr", 11, 5)}, nil
	}
	tenantSrcLinkSubscribe = func(chan<- netlink.LinkUpdate, <-chan struct{}, netlink.LinkSubscribeOptions) error {
		return errors.New("no netlink in a test")
	}
	tenantSrcResubscribeDelay = time.Hour

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	st := tenantSrcStateWithDatapath(fake.NewClientBuilder().WithScheme(scheme).Build())
	err := startTenantSrc(ctx, st, tenantsrc.Settings{Mode: tenantsrcmap.ModeOff}, (&statusRecorder{}).register)
	if err != nil {
		t.Fatal(err)
	}
	res, err := st.tenantSrc.rec.Reconcile(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Attachments != 2 {
		t.Fatalf("pass result = %+v, want the two attachments", res)
	}
	byName := map[string]tenantsrc.AttachmentStatus{}
	for _, a := range st.tenantSrc.rec.Snapshot().Attachments {
		byName[a.VPCAttachment] = a
	}
	if len(byName) != 2 {
		t.Fatalf("snapshot = %+v", st.tenantSrc.rec.Snapshot())
	}
	if a := byName["hd"]; !a.HoldsRule || !a.RuleVPC || !a.Enforced {
		t.Errorf("held = %+v, want a rule holder, in a rule VPC, enforced", a)
	}
	if a := byName["pr"]; a.HoldsRule || !a.RuleVPC || !a.Enforced {
		t.Errorf("peer = %+v, want enforced because its VPC holds a rule", a)
	}
}
