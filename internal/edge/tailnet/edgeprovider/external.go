// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package edgeprovider

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/claim"
	"go.datum.net/galactic/internal/edge/tailnet/datapath"
	"go.datum.net/galactic/internal/edge/tailnet/external"
)

// logoutTimeout bounds an external engine's logout before it closes.
const logoutTimeout = 5 * time.Second

// maxHostname is the longest hostname a tailnet node gets: one DNS label.
const maxHostname = 63

// reportResync is how often an unchanged report is checked against the
// API.
const reportResync = time.Minute

// externalState is an attachment's state in external mode. The provider's
// mutex guards rejection; the reconcile loop alone reads the rest.
type externalState struct {
	// rejection is why the instance is not a node of the tailnet: the
	// tailnet refused the key, or there is no key copy. Empty otherwise.
	rejection galacticv1alpha1.ExternalTailnetReportRejection
	// rejectedKey is the digest of the registration the tailnet last
	// refused: the key and the requested tags (registrationDigest).
	// rejections counts the refusals of that registration in a row, and
	// retryRejected is when it may be tried again (rejectBackoff). A
	// changed key copy or changed tags are tried at once.
	rejectedKey   string
	rejections    int
	retryRejected time.Time
	// startedKey is the digest of the key the running engine started with,
	// and startedTags the ACL tags it registered with, sorted.
	startedKey  string
	startedTags []string
	// failures counts the engine starts that failed in a row for another
	// reason than the key, and nextStart is when the next may begin, so a
	// failing start does not register with the tailnet every pass.
	failures  int
	nextStart time.Time
	// aclDenied is the running engine's count of ACL denials already
	// added to the TUN's acl_denied. Only the reconcile loop reads and
	// writes it, as stopEngine runs there and in shutdown after the loop
	// has stopped, so it needs no lock.
	aclDenied uint64
	// reported is the report spec last written, at reportedAt; nil before
	// the first.
	reported   *galacticv1alpha1.ExternalTailnetReportSpec
	reportedAt time.Time
	// routePrefix is the prefix the link routes into the gVPC: the tailnet
	// prefix, or a Translated link's /96. It is invalid while a Translated
	// link has no /96. The provider's mutex guards it, as gateLocked reads
	// it.
	routePrefix netip.Prefix
	// translated, ref and the fields below are a Translated link's: its
	// ExternalTailnet, each peer's gVPC address by node ID as last read,
	// the digest of the netmap peers last written as ExternalTailnetPeers,
	// and when the peers were last read.
	translated  bool
	ref         galacticv1alpha1.ExternalTailnetReference
	mapped      map[string]netip.Addr
	peersDigest string
	peersReadAt time.Time
}

// ReportName is the name of the ExternalTailnetReport a pod writes for one
// EdgeService, as an attachment is named for its pod and service.
func ReportName(podUID, serviceUID string) string { return "etr-" + podUID + "-" + serviceUID }

// externalHostname is an external engine's name in the customer's tailnet:
// datum-<vpc>-<slot>, lower case, with the VPC name cut to fit one DNS
// label. The tailnet makes the name unique if two nodes share it.
func externalHostname(vpc string, slot int) string {
	suffix := "-" + strconv.Itoa(slot)
	var b strings.Builder
	for _, r := range strings.ToLower(vpc) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	name := strings.Trim(b.String(), "-")
	if limit := maxHostname - len("datum-") - len(suffix); len(name) > limit {
		name = strings.TrimRight(name[:limit], "-")
	}
	if name == "" {
		return "datum" + suffix
	}
	return "datum-" + name + suffix
}

// reconcileExternal serves one ExternalTailnet EdgeService: it checks the
// ExternalTailnet is the service's owner, reads the auth key copy, starts
// the engine on the programmed attachment, keeps the tailnet prefix route
// on the tailnet's primary subnet router (externalRoute), sets what the
// engine's table forwards (reconcilePeers) and reports the engine's state.
//
// Stopping an external engine releases its route claim and logs its node
// out of the customer's tailnet, so only a decisive answer stops it: the
// ExternalTailnet or the key copy is gone or names another owner, or the
// attachment is gone or refused. A failed read keeps the engine running
// and is retried next pass. Every path writes the report, so it never
// claims a node that stopped.
func (p *Provider) reconcileExternal(ctx context.Context, a *attachment, ownerUID types.UID) error {
	defer p.writeReport(ctx, a)
	// Every pass that ends with an engine running, an early return
	// included, keeps the route in step with the netmap, so an instance
	// that lost primary never forwards on a stale claim.
	defer func() {
		if a.engine != nil {
			p.externalRoute(ctx, a)
		}
	}()
	var et galacticv1alpha1.ExternalTailnet
	if err := p.cfg.Client.Get(ctx, a.tailnet, &et); err != nil {
		if apierrors.IsNotFound(err) {
			p.stopEngine(a)
		}
		return fmt.Errorf("read ExternalTailnet %s: %w", a.tailnet, err)
	}
	if et.UID != ownerUID {
		p.stopEngine(a)
		return fmt.Errorf("ExternalTailnet %s is not the EdgeService's owner", a.tailnet)
	}
	p.setRoutePrefix(ctx, a, &et)
	key, digest, err := p.readKeyCopy(ctx, ownerUID)
	if err != nil {
		return err
	}
	if key == "" {
		p.stopEngine(a)
		p.setRejection(a, galacticv1alpha1.ExternalTailnetReportAuthKeyNotFound, "")
		return nil
	}
	if a.ext.rejection == galacticv1alpha1.ExternalTailnetReportAuthKeyNotFound {
		p.setRejection(a, "", "")
	}
	att, err := p.ensureAttachment(ctx, a)
	if err != nil || att == nil {
		return err
	}
	tags := slices.Sorted(slices.Values(et.Spec.Tags))
	registration := registrationDigest(digest, tags)
	if a.engine == nil && p.backingOff(a, registration) {
		return nil
	}
	routes, err := advertisedPrefixes(&et)
	if err != nil {
		return err
	}
	if a.engine != nil && a.ext.startedKey != digest && !a.engine.InPoll() {
		// A registered engine keeps its node when the key rotates; one the
		// tailnet no longer serves, such as an expired node, starts again
		// with the new key.
		p.log.Info("auth key changed while not registered; restarting the engine", "attachment", a.name)
		p.stopEngine(a)
	}
	if a.engine != nil && !slices.Equal(a.ext.startedTags, tags) {
		// A node's ACL tags are fixed when it registers, so a node keeping
		// tags the spec dropped would keep their access. Register again.
		p.log.Info("ACL tags changed; registering the engine again", "attachment", a.name,
			"from", a.ext.startedTags, "to", tags)
		p.stopEngine(a)
	}
	controlURL := et.Spec.ControlURL
	if controlURL == "" {
		controlURL = galacticv1alpha1.ExternalTailnetControlURL
	}
	started := a.engine == nil
	if started && p.cfg.Now().Before(a.ext.nextStart) {
		return nil
	}
	err = p.serve(ctx, a, att, EngineParams{
		Tailnet: a.tailnet, Attachment: a.name, Routes: routes,
		ControlURL: controlURL, AuthKey: key, Tags: slices.Clone(tags),
		Hostname: externalHostname(et.Spec.VPCRef.Name, p.cfg.Slot),
	})
	switch {
	case errors.Is(err, datapath.ErrCredentialsRejected):
		p.rejected(a, registration)
	case err != nil && started:
		// Such as a rate-limited registration, an unreachable control
		// server, or a tailnet that requires logging.
		a.ext.failures++
		a.ext.nextStart = p.cfg.Now().Add(startBackoff(a.ext.failures))
	case err == nil && a.engine != nil:
		p.setRejection(a, "", "")
		if started {
			a.ext.startedKey, a.ext.startedTags, a.ext.failures = digest, tags, 0
			a.ext.rejections = 0
		}
	}
	if err != nil {
		return err
	}
	return p.reconcilePeers(ctx, a)
}

// aclCounter is an engine that counts the packets its own filter drops
// because the tailnet's ACL denies them.
type aclCounter interface {
	ACLDenied() uint64
}

// setRoutePrefix records the prefix et routes into the gVPC, and the
// Translated link's identity. A changed prefix, as when a Translated link's
// /96 is first allocated, drops the route held for the old one first.
func (p *Provider) setRoutePrefix(ctx context.Context, a *attachment, et *galacticv1alpha1.ExternalTailnet) {
	prefix, ok := external.RoutePrefix(et)
	if !ok {
		prefix = netip.Prefix{}
	}
	p.mu.Lock()
	old := a.ext.routePrefix
	p.mu.Unlock()
	if old != prefix {
		if l := p.currentLease(); l != nil && old.IsValid() {
			p.dropRoute(ctx, a, *l)
		}
		p.mu.Lock()
		a.ext.routePrefix = prefix
		p.mu.Unlock()
	}
	a.ext.translated = external.Translated(et)
	a.ext.ref = galacticv1alpha1.ExternalTailnetReference{Namespace: et.Namespace, Name: et.Name, UID: string(et.UID)}
}

// reconcilePeers sets what a's table forwards from its engine's netmap,
// and adds the engine's new ACL denials to the TUN's drops. It runs once
// per reconcile, so a peer that leaves the netmap stops forwarding within
// one Tick. A withdrawn prefix stops at once, even when the netmap cannot
// be read; a new one waits for a netmap. On a Translated link it also
// writes the netmap's peers as ExternalTailnetPeers and reads their gVPC
// addresses; a failure there keeps the addresses last read.
func (p *Provider) reconcilePeers(ctx context.Context, a *attachment) error {
	p.mu.Lock()
	engine, tun, routes := a.engine, a.tun, slices.Clone(a.routes)
	p.mu.Unlock()
	if engine == nil || tun == nil {
		return nil
	}
	// Withdraw any prefix the engine no longer advertises now, so a failed
	// netmap read below cannot keep it forwarding.
	tun.Table().NarrowAdvertised(routes)
	if c, ok := engine.(aclCounter); ok {
		if n := c.ACLDenied(); n > a.ext.aclDenied {
			tun.CountACLDenied(n - a.ext.aclDenied)
			a.ext.aclDenied = n
		}
	}
	nm, err := engine.Netmap(ctx)
	if err != nil {
		return fmt.Errorf("read netmap: %w", err)
	}
	var syncErr error
	if a.ext.translated && engine.InPoll() {
		syncErr = p.syncPeers(ctx, a, nm)
	}
	p.applyPeers(a, nm)
	return syncErr
}

// applyPeers sets what a's table forwards from the netmap nm its engine
// returned.
func (p *Provider) applyPeers(a *attachment, nm datapath.Netmap) {
	p.mu.Lock()
	engine, tun, routes := a.engine, a.tun, slices.Clone(a.routes)
	p.mu.Unlock()
	if engine == nil || tun == nil {
		return
	}
	x := externalPeers(nm, routes, engine.InPoll(), tun.Table())
	if a.ext.translated {
		x = translatedPeers(nm, x, a.ext.mapped)
	}
	tun.Table().SetExternal(x)
}

// translatedPeers maps the peers x forwards for to their gVPC addresses by
// node ID. A peer forwards from its first IPv6 tailnet address only, and
// only once it has a gVPC address, so each mapping is one to one.
func translatedPeers(nm datapath.Netmap, x datapath.External, mapped map[string]netip.Addr) datapath.External {
	admitted := make(map[netip.Addr]bool, len(x.Peers))
	for _, a := range x.Peers {
		admitted[a] = true
	}
	out := datapath.External{Advertised: x.Advertised, Primary: x.Primary, Translated: true}
	for _, peer := range nm.Peers {
		to, ok := mapped[peer.NodeID]
		if peer.NodeID == "" || !ok {
			continue
		}
		addr, ok := peerAddress(peer)
		if !ok || !admitted[addr] {
			continue
		}
		out.Peers = append(out.Peers, addr)
		out.Mappings = append(out.Mappings, datapath.Mapping{Tailnet: addr, Mapped: to})
	}
	return out
}

// peerAddress returns a peer's first IPv6 tailnet address.
func peerAddress(peer datapath.Peer) (netip.Addr, bool) {
	for _, a := range peer.TailnetAddresses {
		if a.Is6() && !a.Is4In6() {
			return a, true
		}
	}
	return netip.Addr{}, false
}

// syncPeers writes an ExternalTailnetPeer for each peer in the netmap nm of
// a Translated link that lacks one, whose tailnet address changed, or whose
// lastSeen is external.PeerSeenRefresh old, and
// reads every peer's gVPC address into a.ext.mapped. It reads the API only
// when the netmap's peers changed, a peer has no address yet, or
// reportResync has passed, so a steady tailnet costs one list a minute.
func (p *Provider) syncPeers(ctx context.Context, a *attachment, nm datapath.Netmap) error {
	p.mu.Lock()
	prefix := a.ext.routePrefix
	p.mu.Unlock()
	if !prefix.IsValid() {
		return nil
	}
	want := map[string]netip.Addr{}
	for _, peer := range nm.Peers {
		if addr, ok := peerAddress(peer); ok && peer.NodeID != "" {
			want[peer.NodeID] = addr
		}
	}
	digest := peersDigest(want)
	complete := true
	for id := range want {
		if _, ok := a.ext.mapped[id]; !ok {
			complete = false
			break
		}
	}
	if complete && digest == a.ext.peersDigest && p.cfg.Now().Sub(a.ext.peersReadAt) < reportResync {
		return nil
	}
	uid := types.UID(a.ext.ref.UID)
	var list galacticv1alpha1.ExternalTailnetPeerList
	if err := p.cfg.Client.List(ctx, &list, client.InNamespace(p.cfg.Pod.Namespace),
		client.MatchingLabels{external.LabelUID: a.ext.ref.UID}); err != nil {
		return fmt.Errorf("list peers: %w", err)
	}
	have := make(map[string]*galacticv1alpha1.ExternalTailnetPeer, len(list.Items))
	mapped := make(map[string]netip.Addr, len(list.Items))
	for i := range list.Items {
		peer := &list.Items[i]
		if peer.Spec.ExternalTailnetRef != a.ext.ref || peer.Name != external.PeerName(uid, peer.Spec.NodeID) {
			continue
		}
		have[peer.Spec.NodeID] = peer
		if addr, err := netip.ParseAddr(peer.Status.Address); err == nil && prefix.Contains(addr) {
			mapped[peer.Spec.NodeID] = addr
		}
	}
	var errs []error
	now := p.cfg.Now()
	seen := &metav1.Time{Time: now}
	for id, addr := range want {
		peer, ok := have[id]
		switch {
		case !ok:
			peer = &galacticv1alpha1.ExternalTailnetPeer{
				ObjectMeta: metav1.ObjectMeta{Namespace: p.cfg.Pod.Namespace, Name: external.PeerName(uid, id),
					Labels: map[string]string{external.LabelUID: a.ext.ref.UID}},
				Spec: galacticv1alpha1.ExternalTailnetPeerSpec{ExternalTailnetRef: a.ext.ref, NodeID: id,
					TailnetAddress: addr.String(), LastSeen: seen},
			}
			if err := p.cfg.Client.Create(ctx, peer); err != nil && !apierrors.IsAlreadyExists(err) {
				errs = append(errs, fmt.Errorf("create peer %s: %w", peer.Name, err))
			}
		case peer.Spec.TailnetAddress != addr.String() || peer.Spec.LastSeen == nil ||
			now.Sub(peer.Spec.LastSeen.Time) >= external.PeerSeenRefresh:
			// lastSeen is refreshed once it is PeerSeenRefresh old, not on
			// every pass, so a steady peer costs one write an hour.
			peer.Spec.TailnetAddress, peer.Spec.LastSeen = addr.String(), seen
			if err := p.cfg.Client.Update(ctx, peer); err != nil && !apierrors.IsConflict(err) {
				errs = append(errs, fmt.Errorf("update peer %s: %w", peer.Name, err))
			}
		}
	}
	a.ext.mapped, a.ext.peersReadAt = mapped, p.cfg.Now()
	if len(errs) == 0 {
		a.ext.peersDigest = digest
	}
	return errors.Join(errs...)
}

// peersDigest identifies a netmap's peers: each node ID with its tailnet
// address.
func peersDigest(peers map[string]netip.Addr) string {
	h := sha256.New()
	for _, id := range slices.Sorted(maps.Keys(peers)) {
		_, _ = fmt.Fprintf(h, "%s=%s\x00", id, peers[id])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// externalPeers is what an external engine's table forwards by, given its
// netmap nm and the advertised routes. A peer forwards from the IPv6
// address the tailnet assigned it, never from a /128 route in its
// AllowedIPs, which another node's subnet route can be. The
// instance holds the route while the netmap makes the engine primary for
// every advertised prefix. While the map stream is down, live is false
// and no peer is admitted that table does not already forward for, so a
// stale netmap never adds one.
func externalPeers(nm datapath.Netmap, routes []netip.Prefix, live bool, table *datapath.Table) datapath.External {
	x := datapath.External{Advertised: routes, Primary: containsAll(nm.PrimaryRoutes, routes)}
	for _, peer := range nm.Peers {
		for _, addr := range peer.TailnetAddresses {
			if !addr.Is6() || addr.Is4In6() || (!live && !table.HasPeer(addr)) {
				continue
			}
			x.Peers = append(x.Peers, addr)
		}
	}
	return x
}

// externalRoute keeps a's claim on the EdgeRoute for the tailnet prefix in
// step with the tailnet: the instance claims the route while it holds its
// lease and its netmap shows it primary for every advertised prefix, and
// releases it as soon as either stops. The tailnet sends the gVPC's
// traffic to its primary subnet router, so the gVPC's route follows it.
//
// The attachment forwards only while core accepts the claim (gateLocked).
// When the instance stops being primary it stops forwarding before it
// releases, so it never forwards once another instance's claim can be
// accepted. A lease that lapses closes the gate at its deadline whatever
// the netmap shows, and a lost lease closes it at once (setLease).
func (p *Provider) externalRoute(ctx context.Context, a *attachment) {
	l := p.currentLease()
	if l == nil {
		return
	}
	p.mu.Lock()
	prefix := a.ext.routePrefix
	p.mu.Unlock()
	if _, ok := p.primary(ctx, a); !ok || !prefix.IsValid() {
		p.dropRoute(ctx, a, *l)
		return
	}
	ok, err := p.claimShard(ctx, a, prefix, *l)
	if err != nil && !apierrors.IsConflict(err) && !apierrors.IsAlreadyExists(err) {
		p.log.Warn("route claim failed", "attachment", a.name, "prefix", prefix, "error", err)
	}
	p.setHeld(a, *l, err == nil && ok)
}

// dropRoute stops a forwarding, then releases its claim if it has one.
func (p *Provider) dropRoute(ctx context.Context, a *attachment, l claim.Lease) {
	p.setHeld(a, l, false)
	p.mu.Lock()
	claimed := len(a.claimed) > 0
	p.mu.Unlock()
	if !claimed {
		return
	}
	p.log.Info("no longer the tailnet's primary subnet router; releasing the route", "attachment", a.name)
	if err := p.releaseRoutes(ctx, a); err != nil {
		p.log.Warn("could not release the route", "attachment", a.name, "error", err)
	}
}

// dropLostPrimaries rechecks, from each running engine's netmap alone,
// that every attachment is still primary, and drops the route of each
// that is not. A pass that cannot list the EdgeServices runs it in place of
// externalRoute, so a lease renewal never extends forwarding on a claim
// the instance should have released. An attachment still primary keeps
// its gate: core moves the route only after fencing this instance's
// lease, which closes the gate. It takes its peers from the same netmap,
// so a peer that left stops forwarding while discovery fails.
func (p *Provider) dropLostPrimaries(ctx context.Context) {
	l := p.currentLease()
	if l == nil {
		return
	}
	p.mu.Lock()
	running := make([]*attachment, 0, len(p.attachments))
	for _, a := range p.attachments {
		if a.engine != nil {
			running = append(running, a)
		}
	}
	p.mu.Unlock()
	for _, a := range running {
		nm, ok := p.primary(ctx, a)
		if !ok {
			p.dropRoute(ctx, a, *l)
			continue
		}
		// Still primary, so it keeps forwarding: apply the same netmap's
		// peers, so a peer that left stops within one Tick even while
		// discovery fails.
		p.applyPeers(a, nm)
	}
}

// setHeld records whether core accepts a's claim on the tailnet prefix
// route under l, and gates a's forwarding on it. A record made under a
// lease since lost or renewed at another epoch is dropped.
func (p *Provider) setHeld(a *attachment, l claim.Lease, held bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lease == nil || p.lease.Epoch != l.Epoch {
		return
	}
	prefix := a.ext.routePrefix
	if held != a.held[prefix] {
		p.log.Info("tailnet route holder changed", "attachment", a.name, "prefix", prefix, "holder", held)
	}
	clear(a.held)
	if held && prefix.IsValid() {
		a.held[prefix] = true
	}
	p.gateLocked(a)
}

// primary reports whether a's engine is a node of the tailnet whose netmap
// shows it the primary subnet router for every prefix it advertises. While
// the map stream is down the netmap may be stale, so it reports false: the
// instance releases its claim and claims again, at the next epoch, once
// the stream is back and still shows it primary. It returns the netmap it
// read, so the caller can apply the same snapshot's peers.
func (p *Provider) primary(ctx context.Context, a *attachment) (datapath.Netmap, bool) {
	p.mu.Lock()
	engine, routes := a.engine, slices.Clone(a.routes)
	p.mu.Unlock()
	if engine == nil || !engine.InPoll() {
		return datapath.Netmap{}, false
	}
	nm, err := engine.Netmap(ctx)
	if err != nil {
		return datapath.Netmap{}, false
	}
	return nm, nm.NodeID != "" && containsAll(nm.PrimaryRoutes, routes)
}

// registrationDigest identifies a registration attempt: the key's digest
// and the sorted ACL tags the node requests.
func registrationDigest(keyDigest string, tags []string) string {
	sum := sha256.Sum256([]byte(keyDigest + "\x00" + strings.Join(tags, "\x00")))
	return hex.EncodeToString(sum[:])
}

// startBackoff is how long to wait after the nth failed engine start in a
// row: one second, doubling to a minute.
func startBackoff(n int) time.Duration {
	d := time.Second
	for i := 1; i < n && d < time.Minute; i++ {
		d *= 2
	}
	return min(d, time.Minute)
}

// backingOff reports whether the tailnet last refused registration, the
// digest of a key and its tags, and rejectBackoff has not yet passed since.
// The same key and tags usually fail the same way, but a change to the
// tailnet's policy, such as a tag owner for a requested tag, can make them
// valid.
func (p *Provider) backingOff(a *attachment, registration string) bool {
	return a.ext.rejection == galacticv1alpha1.ExternalTailnetReportCredentialsRejected &&
		a.ext.rejectedKey == registration && p.cfg.Now().Before(a.ext.retryRejected)
}

// rejected records that the tailnet refused registration, and when it may be
// tried again. Refusals of one registration in a row lengthen the wait.
func (p *Provider) rejected(a *attachment, registration string) {
	if a.ext.rejectedKey != registration {
		a.ext.rejections = 0
	}
	a.ext.rejections++
	a.ext.retryRejected = p.cfg.Now().Add(rejectBackoff(a.ext.rejections))
	p.setRejection(a, galacticv1alpha1.ExternalTailnetReportCredentialsRejected, registration)
	a.ext.failures = 0
}

// rejectBackoff is how long to wait before trying a registration the
// tailnet refused n times in a row again: one minute, doubling to 30
// minutes.
func rejectBackoff(n int) time.Duration {
	d := time.Minute
	for i := 1; i < n && d < 30*time.Minute; i++ {
		d *= 2
	}
	return min(d, 30*time.Minute)
}

// setRejection records why a is not registered, logging a change.
func (p *Provider) setRejection(a *attachment, r galacticv1alpha1.ExternalTailnetReportRejection, digest string) {
	p.mu.Lock()
	changed := a.ext.rejection != r
	a.ext.rejection, a.ext.rejectedKey = r, digest
	p.mu.Unlock()
	if changed && r != "" {
		p.log.Warn("not registered with the tailnet", "attachment", a.name, "tailnet", a.tailnet, "reason", r)
	}
}

// readKeyCopy reads the auth key copy of the ExternalTailnet uid in the
// pod's namespace and returns the key and its digest. It returns an empty
// key when there is no copy, or the copy names another ExternalTailnet.
func (p *Provider) readKeyCopy(ctx context.Context, uid types.UID) (string, string, error) {
	var s corev1.Secret
	err := p.cfg.Client.Get(ctx, client.ObjectKey{Namespace: p.cfg.Pod.Namespace, Name: external.KeyCopyName(uid)}, &s)
	if apierrors.IsNotFound(err) {
		return "", "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("read auth key copy: %w", err)
	}
	if s.Labels[external.LabelUID] != string(uid) {
		p.log.Warn("auth key copy names another ExternalTailnet; not using it", "secret", s.Name,
			"label", s.Labels[external.LabelUID])
		return "", "", nil
	}
	key := strings.TrimSpace(string(s.Data[external.KeyCopyDataKey]))
	if key == "" {
		return "", "", nil
	}
	sum := sha256.Sum256([]byte(key))
	return key, hex.EncodeToString(sum[:]), nil
}

// advertisedPrefixes parses et's advertised prefixes, sorted.
func advertisedPrefixes(et *galacticv1alpha1.ExternalTailnet) ([]netip.Prefix, error) {
	routes := make([]netip.Prefix, 0, len(et.Spec.AdvertisedPrefixes))
	for _, s := range et.Spec.AdvertisedPrefixes {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("ExternalTailnet %s/%s: advertised prefix %q: %w", et.Namespace, et.Name, s, err)
		}
		routes = append(routes, pfx.Masked())
	}
	slices.SortFunc(routes, netip.Prefix.Compare)
	return slices.Compact(routes), nil
}

// containsAll reports whether have holds every prefix of want, and want
// is not empty.
func containsAll(have, want []netip.Prefix) bool {
	if len(want) == 0 {
		return false
	}
	for _, w := range want {
		if !slices.Contains(have, w) {
			return false
		}
	}
	return true
}

// reportSpec is a's report as its engine sees the tailnet now.
func (p *Provider) reportSpec(ctx context.Context, a *attachment) galacticv1alpha1.ExternalTailnetReportSpec {
	p.mu.Lock()
	engine, routes, rejection := a.engine, slices.Clone(a.routes), a.ext.rejection
	p.mu.Unlock()
	spec := galacticv1alpha1.ExternalTailnetReportSpec{
		PodUID:      p.cfg.Pod.UID,
		InstanceRef: galacticv1alpha1.EdgeInstanceReference{Name: p.inst.Name},
		ServiceRef: galacticv1alpha1.EdgeServiceReference{Namespace: a.svc.Namespace, Name: a.svc.Name,
			UID: string(a.svcUID)},
		Rejection: rejection,
	}
	if engine == nil || !engine.InPoll() {
		return spec
	}
	nm, err := engine.Netmap(ctx)
	if err != nil || nm.NodeID == "" {
		return spec
	}
	spec.Registered, spec.Rejection, spec.NodeID = true, "", nm.NodeID
	for _, addr := range nm.Addresses {
		if len(spec.TailnetAddresses) == 4 {
			break
		}
		spec.TailnetAddresses = append(spec.TailnetAddresses, addr.String())
	}
	slices.Sort(spec.TailnetAddresses)
	spec.RoutesApproved = containsAll(nm.ApprovedRoutes, routes)
	spec.Primary = containsAll(nm.PrimaryRoutes, routes)
	return spec
}

// writeReport writes a's ExternalTailnetReport when it changed, and checks
// it against the API every reportResync, so a report deleted or changed by
// someone else is written again. Failures are logged; the next pass writes
// it again.
func (p *Provider) writeReport(ctx context.Context, a *attachment) {
	spec := p.reportSpec(ctx, a)
	if a.ext.reported != nil && reflect.DeepEqual(*a.ext.reported, spec) &&
		p.cfg.Now().Sub(a.ext.reportedAt) < reportResync {
		return
	}
	name := ReportName(p.cfg.Pod.UID, string(a.svcUID))
	var r galacticv1alpha1.ExternalTailnetReport
	err := p.cfg.Client.Get(ctx, client.ObjectKey{Namespace: p.cfg.Pod.Namespace, Name: name}, &r)
	switch {
	case apierrors.IsNotFound(err):
		r = galacticv1alpha1.ExternalTailnetReport{
			ObjectMeta: metav1.ObjectMeta{Namespace: p.cfg.Pod.Namespace, Name: name},
			Spec:       spec,
		}
		err = p.cfg.Client.Create(ctx, &r)
	case err != nil:
	case r.Spec.PodUID != spec.PodUID || r.Spec.ServiceRef != spec.ServiceRef || r.Spec.InstanceRef != spec.InstanceRef:
		err = fmt.Errorf("report %s names pod %q and service %q", name, r.Spec.PodUID, r.Spec.ServiceRef.UID)
	case reflect.DeepEqual(r.Spec, spec):
	default:
		r.Spec = spec
		err = p.cfg.Client.Update(ctx, &r)
	}
	if err != nil {
		p.log.Warn("could not write report", "report", name, "error", err)
		return
	}
	a.ext.reported, a.ext.reportedAt = &spec, p.cfg.Now()
	p.log.Debug("report written", "report", name, "registered", spec.Registered, "rejection", spec.Rejection,
		"routesApproved", spec.RoutesApproved, "primary", spec.Primary)
}

// deleteReport deletes a's ExternalTailnetReport in external mode.
func (p *Provider) deleteReport(ctx context.Context, a *attachment) error {
	if p.cfg.Mode != ModeExternal {
		return nil
	}
	r := &galacticv1alpha1.ExternalTailnetReport{ObjectMeta: metav1.ObjectMeta{
		Namespace: p.cfg.Pod.Namespace, Name: ReportName(p.cfg.Pod.UID, string(a.svcUID))}}
	if err := client.IgnoreNotFound(p.cfg.Client.Delete(ctx, r)); err != nil {
		return fmt.Errorf("delete report %s: %w", r.Name, err)
	}
	a.ext.reported = nil
	return nil
}
