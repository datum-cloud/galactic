// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	bgpv1alpha1 "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/config"
	"go.datum.net/galactic/internal/crdnames"
	"go.datum.net/galactic/internal/plumbing/ebpf/metrics"
	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
	"go.datum.net/galactic/internal/plumbing/ebpf/tenantsrcmap"
	"go.datum.net/galactic/internal/plumbing/intf"
	"go.datum.net/galactic/internal/plumbing/nldump"
	"go.datum.net/galactic/internal/tenantsrc"
)

// Pacing of the tenant source-check reconcile. A burst of link and
// advertisement events, as one pod start produces, runs one pass after
// tenantSrcDebounce. A failed pass is retried after a backoff that starts at
// tenantSrcRetryInitial and doubles to tenantSrcRetryMax, since no event
// reports that a failure has cleared. Vars so tests can shrink them.
var (
	tenantSrcDebounce     = 250 * time.Millisecond
	tenantSrcRetryInitial = time.Second
	tenantSrcRetryMax     = 60 * time.Second
	// tenantSrcProbeInterval is how often the runner checks that the rows its
	// last pass wrote are still in the table.
	tenantSrcProbeInterval = 15 * time.Second
)

// tenantSrcLinkSubscribe is the netlink link subscription the source-check
// watch reads, and tenantSrcResubscribeDelay how long it waits after the
// subscription fails or ends. Vars so tests can feed synthetic updates.
var (
	tenantSrcLinkSubscribe    = netlink.LinkSubscribeWithOptions
	tenantSrcResubscribeDelay = 5 * time.Second
	tenantSrcListLinks        = nldump.LinkList
	startAdvertisementWatchFn = startAdvertisementWatch
	tenantSrcNewRuleHolderFn  = newTenantRuleHolder
	tenantSrcTableFn          = func(objs *prog.UsidObjects) tenantsrc.Table { return tenantsrcmap.NewFromObjects(objs) }
)

// loadTenantSrcSettings reads the check's mode from the environment. Run
// calls it before it loads the datapath, so an unknown mode stops the daemon
// at startup instead of leaving the check silently off.
func loadTenantSrcSettings() (tenantsrc.Settings, error) {
	s, err := tenantsrc.LoadSettings(os.Getenv)
	if err != nil {
		return s, fmt.Errorf("tenant source-block check: %w", err)
	}
	return s, nil
}

// tenantSrcRunner runs the source-check reconciler whenever an attachment
// changes.
type tenantSrcRunner struct {
	rec    *tenantsrc.Reconciler
	kickCh chan struct{}
	// retrying is set while the retry after a failed pass is pending.
	retrying atomic.Bool

	// Pacing, copied from the package variables when the runner is built so a
	// running pass never reads a variable a test changes.
	debounce, retryInitial, retryMax, probe time.Duration
}

func newTenantSrcRunner() *tenantSrcRunner {
	return &tenantSrcRunner{
		kickCh:       make(chan struct{}, 1),
		debounce:     tenantSrcDebounce,
		retryInitial: tenantSrcRetryInitial,
		retryMax:     tenantSrcRetryMax,
		probe:        tenantSrcProbeInterval,
	}
}

// kick asks for a pass. A pass already pending covers this request.
func (r *tenantSrcRunner) kick() {
	if r == nil {
		return
	}
	select {
	case r.kickCh <- struct{}{}:
	default:
	}
}

// probeRows asks for a pass whenever a row the last pass wrote is gone from the
// live table. Nothing reports a row removed from a running daemon's map, and
// until a pass writes it again the workload's advertisement still says its
// source address is checked, so the table is read on a timer. A map recreated
// at load is covered by the startup pass instead.
//
// While a retry is pending, the retry does the kicking and the probe stays out
// of the way, so a pass that keeps failing is not run every probe interval.
// Each warning is logged when its state changes, not on every probe.
func (r *tenantSrcRunner) probeRows(ctx context.Context) {
	ticker := time.NewTicker(r.probe)
	defer ticker.Stop()
	var lastErr string
	var wasLost bool
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		lost, err := r.rec.RowsLost()
		if err != nil {
			if msg := err.Error(); msg != lastErr {
				slog.Warn("Tenant source-block check cannot read its rows to look for lost ones", "err", err)
				lastErr = msg
			}
			continue
		}
		lastErr = ""
		if lost && !wasLost {
			slog.Warn("Tenant source-block check rows were lost; running a pass to restore them")
		}
		wasLost = lost
		if lost && !r.retrying.Load() {
			r.kick()
		}
	}
}

// run reconciles after each kick until ctx ends.
func (r *tenantSrcRunner) run(ctx context.Context) {
	go r.probeRows(ctx)
	backoff := r.retryInitial
	var lastErr string
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.kickCh:
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(r.debounce):
		}
		select {
		case <-r.kickCh:
		default:
		}

		res, err := r.rec.Reconcile(ctx)
		if err != nil {
			if msg := err.Error(); msg != lastErr {
				slog.Warn("Tenant source-block check pass failed; the table keeps its previous rows, retrying",
					"err", err, "retryIn", backoff)
				lastErr = msg
			}
			// One retry at a time: a probe or an event while it is pending must
			// not start a second chain.
			if r.retrying.CompareAndSwap(false, true) {
				time.AfterFunc(backoff, func() {
					r.retrying.Store(false)
					r.kick()
				})
				backoff = min(backoff*2, r.retryMax)
			}
			continue
		}
		backoff, lastErr = r.retryInitial, ""
		if res.Rows.Changed() || res.ModeSet {
			slog.Info("Tenant source-block check updated", "attachments", res.Attachments,
				"added", res.Rows.Added, "updated", res.Rows.Updated, "removed", res.Rows.Removed,
				"modeSet", res.ModeSet)
		}
	}
}

// startTenantSrc starts the tenant source-block check's control plane: it
// writes the mode and every attachment's block into the datapath's maps, and
// keeps them in step with attachments as they come, change and go.
//
// A pass runs on every link change of a host-side attachment interface and
// every BGPAdvertisement change, which is where an attachment's block comes
// from, through one debounced runner. The eBPF GC tick also asks for a pass,
// to restore rows a recreated map lost. No event reports a row removed from the
// live map, so the runner also reads the table every tenantSrcProbeInterval and
// runs a pass when a row is gone.
//
// The check fails closed. With the mode audit or enforce, a missing
// Kubernetes client, a BGPAdvertisement watch that cannot start, or a
// reconciler that cannot be built is an error, and Run stops, since a daemon
// that carried on would forward every workload unchecked. With the mode off
// the check is not needed, so these only log, and register reports the
// configured mode as not running. A nil st.objs is a test fake with no
// datapath, and nothing happens.
func startTenantSrc(
	ctx context.Context, st *ebpfDatapathState, settings tenantsrc.Settings,
	register func(metrics.TenantSrcStatus),
) error {
	if st.objs == nil {
		return nil
	}
	cannotRun := func(why string, err error) error {
		if settings.Mode != tenantsrcmap.ModeOff {
			if err == nil {
				return fmt.Errorf("tenant source-block check (%s=%s): %s",
					config.EnvCNITenantSourceCheck, settings.Mode, why)
			}
			return fmt.Errorf("tenant source-block check (%s=%s): %s: %w",
				config.EnvCNITenantSourceCheck, settings.Mode, why, err)
		}
		slog.Warn("Tenant source-block check is not running", "reason", why, "err", err)
		register(notRunningTenantSrc{mode: settings.Mode})
		return nil
	}
	if st.k8sClient == nil {
		return cannotRun("no Kubernetes client to read attachment blocks from", nil)
	}

	runner := newTenantSrcRunner()
	reader, err := startAdvertisementWatchFn(ctx, st.namespace, runner.kick)
	if err != nil {
		return cannotRun("could not watch BGPAdvertisements", err)
	}
	rules, err := tenantSrcNewRuleHolderFn(ctx, st.nodeName, runner.kick)
	if err != nil {
		return cannotRun("could not watch EgressExitRules", err)
	}
	rec, err := tenantsrc.New(tenantSrcOptions(settings, tenantSrcTableFn(st.objs), reader, st, rules))
	if err != nil {
		return cannotRun("could not build the reconciler", err)
	}
	runner.rec = rec
	st.tenantSrc = runner
	register(rec)

	slog.Info("Tenant source-block check starting", "mode", settings.Mode.String())
	go runner.run(ctx)
	subscribe, delay := tenantSrcLinkSubscribe, tenantSrcResubscribeDelay
	go watchLinks(ctx, runner.kick, subscribe, delay)
	runner.kick()
	return nil
}

// tenantSrcOptions assembles the reconciler's options. The rule holder is part
// of them: without it no attachment is checked in enforce mode for a rule.
func tenantSrcOptions(
	settings tenantsrc.Settings, table tenantsrc.Table, reader advertisementReader, st *ebpfDatapathState,
	rules tenantsrc.RuleHolder,
) tenantsrc.Options {
	return tenantsrc.Options{
		Settings:  settings,
		Table:     table,
		Source:    &tenantAttachmentSource{reader: reader, nodeName: st.nodeName, listLinks: tenantSrcListLinks},
		Rules:     rules,
		Publisher: &advertisementPublisher{reader: reader, writer: st.k8sClient, nodeName: st.nodeName},
	}
}

// notRunningTenantSrc is the status of a check that is configured but not
// running, so the metrics still report its mode.
type notRunningTenantSrc struct{ mode tenantsrcmap.Mode }

func (n notRunningTenantSrc) Snapshot() tenantsrc.Snapshot { return tenantsrc.NotRunning(n.mode) }

// tenantAttachmentSource lists the attachments on this node: every interface
// named like an attachment's host side and enslaved to a VRF, with the block
// and addressing mode its BGPAdvertisement records.
type tenantAttachmentSource struct {
	reader    advertisementReader
	nodeName  string
	listLinks func() ([]netlink.Link, error)

	// warned remembers the unparsable prefixes already logged, so one bad
	// advertisement logs once and not on every pass. Only Attachments, which
	// the reconciler calls one pass at a time, touches it.
	warned map[string]struct{}
}

// advertisementReader reads BGPAdvertisements from a cache. synced is false
// until the cache has listed them all, and a pass before then must not run:
// an attachment whose advertisement the cache has not seen yet would read as
// having no block.
type advertisementReader interface {
	client.Reader
	Synced() bool
	namespace() string
}

func (s *tenantAttachmentSource) Attachments(ctx context.Context) ([]tenantsrc.Attachment, error) {
	if !s.reader.Synced() {
		return nil, errors.New("the BGPAdvertisement cache has not synced")
	}
	links, err := s.listLinks()
	if err != nil {
		return nil, fmt.Errorf("list kernel interfaces: %w", err)
	}
	vrfs := map[int]bool{}
	for _, l := range links {
		if _, ok := l.(*netlink.Vrf); ok {
			vrfs[l.Attrs().Index] = true
		}
	}

	var out []tenantsrc.Attachment
	for _, l := range links {
		attrs := l.Attrs()
		vpc, vpcAttachment, ok := intf.ParseInterfaceNameHost(attrs.Name)
		if !ok || !vrfs[attrs.MasterIndex] {
			continue
		}
		//nolint:gosec // a kernel ifindex
		ifindex := uint32(attrs.Index)
		a := tenantsrc.Attachment{VPC: vpc, VPCAttachment: vpcAttachment, HostIfindex: ifindex}
		var adv bgpv1alpha1.BGPAdvertisement
		key := types.NamespacedName{
			Namespace: s.reader.namespace(),
			Name:      crdnames.BGPAdvertisementName(vpc, vpcAttachment, s.nodeName),
		}
		switch err := s.reader.Get(ctx, key, &adv); {
		case err == nil:
			a.SelfManaged = adv.Annotations[crdnames.AnnotationNoAddressing] == crdnames.AnnotationNoAddressingValue
			for _, p := range adv.Spec.Prefixes {
				prefix, err := netip.ParsePrefix(string(p))
				if err != nil {
					s.warnUnparsable(key.Name, string(p), err)
					continue
				}
				if !prefix.Addr().Is6() || prefix.Addr().Is4In6() {
					continue
				}
				a.IPv6Blocks = append(a.IPv6Blocks, prefix.Masked())
			}
		case apierrors.IsNotFound(err):
			// The advertisement is not written yet, or is gone. The attachment
			// has no block for now, and the advertisement's own event runs
			// another pass.
		default:
			return nil, fmt.Errorf("get BGPAdvertisement %s: %w", key.Name, err)
		}
		out = append(out, a)
	}
	return out, nil
}

// warnUnparsable logs, once per advertisement and prefix, a prefix the check
// cannot read. The attachment then reads as having no IPv6 block, or one block
// fewer, which is why it is worth a line.
func (s *tenantAttachmentSource) warnUnparsable(advertisement, prefix string, err error) {
	key := advertisement + " " + prefix
	if _, ok := s.warned[key]; ok {
		return
	}
	if s.warned == nil {
		s.warned = map[string]struct{}{}
	}
	s.warned[key] = struct{}{}
	slog.Warn("BGPAdvertisement carries a prefix the tenant source-block check cannot read; ignoring it",
		"advertisement", advertisement, "prefix", prefix, "err", err)
}

// advertisementPublisher records, as annotations on each attachment's
// BGPAdvertisement, whether the check covers the attachment.
type advertisementPublisher struct {
	reader   advertisementReader
	writer   client.Client
	nodeName string
}

func (p *advertisementPublisher) Publish(ctx context.Context, statuses []tenantsrc.AttachmentStatus) error {
	var firstErr error
	for _, st := range statuses {
		var adv bgpv1alpha1.BGPAdvertisement
		key := types.NamespacedName{
			Namespace: p.reader.namespace(),
			Name:      crdnames.BGPAdvertisementName(st.VPC, st.VPCAttachment, p.nodeName),
		}
		if err := p.reader.Get(ctx, key, &adv); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			return fmt.Errorf("get BGPAdvertisement %s: %w", key.Name, err)
		}
		eligible, reason := crdnames.AnnotationSourceCheckIneligibleValue, string(st.Reason)
		if st.Eligible {
			eligible, reason = crdnames.AnnotationSourceCheckEligibleValue, ""
		}
		if st.Eligible && st.Enforced {
			eligible = crdnames.AnnotationSourceCheckEnforcedValue
		}
		if adv.Annotations[crdnames.AnnotationSourceCheckEligible] == eligible &&
			adv.Annotations[crdnames.AnnotationSourceCheckReason] == reason {
			continue
		}

		patched := adv.DeepCopy()
		if patched.Annotations == nil {
			patched.Annotations = map[string]string{}
		}
		patched.Annotations[crdnames.AnnotationSourceCheckEligible] = eligible
		if reason == "" {
			delete(patched.Annotations, crdnames.AnnotationSourceCheckReason)
		} else {
			patched.Annotations[crdnames.AnnotationSourceCheckReason] = reason
		}
		if err := p.writer.Patch(ctx, patched, client.MergeFrom(&adv)); err != nil && !apierrors.IsNotFound(err) {
			if firstErr == nil {
				firstErr = fmt.Errorf("patch BGPAdvertisement %s: %w", key.Name, err)
			}
		}
	}
	return firstErr
}

// cacheAdvertisementReader reads BGPAdvertisements from a controller-runtime
// cache.
type cacheAdvertisementReader struct {
	client.Reader
	ns     string
	synced atomic.Bool
}

func (c *cacheAdvertisementReader) Synced() bool { return c.synced.Load() }

func (c *cacheAdvertisementReader) namespace() string { return c.ns }

// startAdvertisementWatch starts an informer on namespace's BGPAdvertisements
// for the life of ctx, calling onChange on every add, update and delete. It
// returns once the informer is registered, not once it has synced; the reader
// reports Synced from then on and calls onChange once.
func startAdvertisementWatch(ctx context.Context, namespace string, onChange func()) (advertisementReader, error) {
	restConfig, err := newRestConfigFn()
	if err != nil {
		return nil, fmt.Errorf("load in-cluster config: %w", err)
	}
	c, err := cache.New(restConfig, cache.Options{
		Scheme:            scheme,
		DefaultNamespaces: map[string]cache.Config{namespace: {}},
	})
	if err != nil {
		return nil, fmt.Errorf("create BGPAdvertisement cache: %w", err)
	}
	informer, err := c.GetInformer(ctx, &bgpv1alpha1.BGPAdvertisement{}, cache.BlockUntilSynced(false))
	if err != nil {
		return nil, fmt.Errorf("get BGPAdvertisement informer: %w", err)
	}
	if _, err := informer.AddEventHandler(toolscache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { onChange() },
		UpdateFunc: func(any, any) { onChange() },
		DeleteFunc: func(any) { onChange() },
	}); err != nil {
		return nil, fmt.Errorf("watch BGPAdvertisements: %w", err)
	}

	reader := &cacheAdvertisementReader{Reader: c, ns: namespace}
	go func() {
		if err := c.Start(ctx); err != nil {
			slog.Error("BGPAdvertisement watch stopped", "err", err)
		}
	}()
	go func() {
		if c.WaitForCacheSync(ctx) {
			reader.synced.Store(true)
			onChange()
		}
	}()
	return reader, nil
}

// linkSubscribeFunc is the shape of netlink.LinkSubscribeWithOptions.
type linkSubscribeFunc func(chan<- netlink.LinkUpdate, <-chan struct{}, netlink.LinkSubscribeOptions) error

// watchLinks calls onChange when a host-side attachment interface appears,
// disappears or changes its VRF master, until ctx ends. A failed or ended
// subscription is retried after delay, and each resubscription ends with one
// onChange, since a change in the gap went unseen. startTenantSrc hands it
// tenantSrcLinkSubscribe and tenantSrcResubscribeDelay as they were then, so
// the goroutine never reads the package variables a test replaces while it
// runs.
func watchLinks(ctx context.Context, onChange func(), subscribe linkSubscribeFunc, delay time.Duration) {
	for {
		if err := watchTenantSrcLinksOnce(ctx, onChange, subscribe); err != nil {
			slog.Warn("Failed to subscribe to attachment interface changes for the tenant source-block check, "+
				"will retry", "err", err, "retryIn", delay)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
			onChange()
		}
	}
}

func watchTenantSrcLinksOnce(ctx context.Context, onChange func(), subscribe linkSubscribeFunc) error {
	updates := make(chan netlink.LinkUpdate, 64)
	done := make(chan struct{})
	defer close(done)
	if err := subscribe(updates, done, netlink.LinkSubscribeOptions{
		ErrorCallback: func(err error) { slog.Debug("Tenant source-check link subscription error", "err", err) },
	}); err != nil {
		return err
	}
	masters := map[int32]int{}
	for {
		select {
		case <-ctx.Done():
			return nil
		case u, ok := <-updates:
			if !ok {
				slog.Warn("Attachment interface subscription ended, will resubscribe")
				return nil
			}
			if tenantSrcLinkChanged(masters, u) {
				onChange()
			}
		}
	}
}

// tenantSrcLinkChanged reports whether u shows a host-side attachment
// interface appearing, disappearing or changing its master, given the master
// last seen per interface index, which it updates. A link is reported again on
// every change to any attribute, so only these transitions count.
func tenantSrcLinkChanged(masters map[int32]int, u netlink.LinkUpdate) bool {
	if u.Link == nil {
		return false
	}
	attrs := u.Attrs()
	if _, _, ok := intf.ParseInterfaceNameHost(attrs.Name); !ok {
		return false
	}
	if u.Header.Type == unix.RTM_DELLINK {
		_, seen := masters[u.Index]
		delete(masters, u.Index)
		return seen
	}
	was, seen := masters[u.Index]
	masters[u.Index] = attrs.MasterIndex
	return !seen || was != attrs.MasterIndex
}
