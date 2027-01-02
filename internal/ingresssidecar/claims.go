// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package ingresssidecar

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	workerv1alpha1 "go.datum.net/galactic/api/galactic/worker/v1alpha1"
	"go.datum.net/galactic/pkg/workerclient"
)

// ClaimClient is the part of the Worker client the claim manager uses.
// *workerclient.Client implements it.
type ClaimClient interface {
	Request(ctx context.Context, key *workerv1alpha1.ClaimKey, generation uint64,
		spec *workerv1alpha1.ClaimSpec) (*workerv1alpha1.ClaimStatus, error)
	Update(ctx context.Context, key *workerv1alpha1.ClaimKey, generation uint64,
		spec *workerv1alpha1.ClaimSpec) (*workerv1alpha1.ClaimStatus, error)
	Release(ctx context.Context, key *workerv1alpha1.ClaimKey, generation uint64) (
		*workerv1alpha1.ClaimStatus, error)
}

// ProxyAttachment is the proxy's own VPCAttachment in one VPC on this node.
// Its addresses are the proxy's gateway addresses in the VPC: Envoy's
// upstream sockets send from them, and replies return to them.
type ProxyAttachment struct {
	VPC       string
	UID       string
	Addresses []netip.Addr
}

// BackendAttachment is one backend of the proxy: an EndpointSlice address
// and the VPCAttachment that holds it.
type BackendAttachment struct {
	VPC     string
	UID     string
	Address netip.Addr
}

// ClaimInputs reads what the claims are made of.
type ClaimInputs interface {
	// Attachments returns the proxy's attachments on this node.
	Attachments(ctx context.Context) ([]ProxyAttachment, error)
	// Backends returns every backend whose attachment is known.
	Backends(ctx context.Context) ([]BackendAttachment, error)
}

// PodLink configures the pod's end of a VPC's routed link, in the pod's
// network namespace.
type PodLink interface {
	// Configure enslaves the link podEnd to vpc's VRF, assigns it the
	// gateway addresses and sets it up. With in-pod encapsulation it routes
	// each address in local through the link to hostLL in the VRF's table,
	// removing any other route it made there, and returns an error wrapping
	// errVRFMissing while the VRF does not exist. Without, it creates the
	// VRF and routes all of the VRF's traffic through the link to hostLL,
	// ignoring local.
	Configure(vpc, podEnd string, gateway []netip.Addr, hostLL netip.Addr, local []netip.Addr) error
	// Configured reports whether an earlier container of this pod left podEnd
	// configured: up, in vpc's VRF, and with a default route in the VRF. It
	// changes nothing.
	Configured(vpc, podEnd string) bool
	// SetLoaded records in the pod's network namespace that the sidecar has
	// been ready with claims claims in place.
	SetLoaded(claims int) error
	// Loaded returns the last recorded number of claims, and false when no
	// container of this pod has recorded one.
	Loaded() (int, bool)
}

// errVRFMissing is returned while the VPC's VRF in the pod is not created
// yet. With in-pod encapsulation the Store creates it with the VPC's first
// backend route.
var errVRFMissing = errors.New("the VPC's VRF does not exist in the pod yet")

// The states a VPC's claim reports in worker_claims.
const (
	ClaimReady    = "ready"
	ClaimPending  = "pending"
	ClaimRefused  = "refused"
	ClaimNotWired = "unconfigured"
)

// The reasons an unconfigured claim reports.
const (
	// ReasonVRFMissing: with in-pod encapsulation, the Store has not created
	// the VPC's pod VRF yet.
	ReasonVRFMissing = "VRFMissing"
	// ReasonPodEndNotConfigured: Worker has not reported the routed link's
	// ends yet, or configuring the pod end failed.
	ReasonPodEndNotConfigured = "PodEndNotConfigured"
)

// claimState is the manager's record of one VPC's claim.
type claimState struct {
	key  *workerv1alpha1.ClaimKey
	gen  uint64
	spec *workerv1alpha1.ClaimSpec
	// gateway are the proxy attachment's addresses.
	gateway []netip.Addr
	// backends maps a destination attachment UID to its addresses.
	backends map[string][]netip.Addr
	status   *workerv1alpha1.ClaimStatus
	// refused is the reason Worker last refused a call, until one succeeds.
	refused string
	// unanswered is true when the last call got no answer.
	unanswered bool
	// accepted is true once Worker accepted a call for this pod: status then
	// describes this pod's link, not one of the proxy's previous pod.
	accepted bool
	// wired is true once the pod end is configured for the current status.
	wired   bool
	wireErr error
	// vrfMissingLogged is true once the wait for the VPC's VRF was logged.
	vrfMissingLogged bool
	podEnd           string
	hostLL           netip.Addr
	localSet         []netip.Addr
}

// Claims keeps one Worker socket claim per VPC the proxy serves, and wires
// the pod end of each claim's routed link.
//
// The claim's attachment is the proxy's own VPCAttachment in the VPC on this
// node, and its destinations are the VPCAttachments of the VPC's backends.
// Worker gives the claim a routed link from the VPC's host VRF into this pod
// and resolves each destination to Local or Fabric. Without in-pod
// encapsulation the link is the VRF's default route and carries every
// backend's traffic into the host VRF. With it, the manager routes a Local
// backend over the link and leaves a Fabric backend to the VRF's default
// route into the sidecar's encapsulating datapath. Replies to the gateway
// address return over the link in every case.
//
// A claim serves one pod. While another pod of the proxy still holds it,
// Worker refuses this pod with ClaimHeldByAnotherPod, and the manager keeps
// retrying, reporting not ready, until that pod is gone.
//
// Once ready, the manager stays ready. The proxy serves every VPC, and other
// traffic, so a claim that fails is reported in the metrics and never takes
// the pod out of service.
type Claims struct {
	client  ClaimClient
	inputs  ClaimInputs
	link    PodLink
	node    string
	metrics *ClaimMetrics
	log     *slog.Logger

	mu       sync.Mutex
	claims   map[string]*claimState
	observed map[string]*workerv1alpha1.ClaimStatus
	// loaded is the claim count last passed to SetLoaded, or -1.
	loaded int
	// passed is true once a pass has begun, and leftovers no longer count.
	passed bool

	// nodeFault is why no claim can work on this node, or "".
	nodeFault string
	// settling is when the passes that decide readiness began: the first one
	// since Worker last left every call without an answer, or another pod
	// held a claim. It is zero while either lasts.
	settling time.Time
	// resyncing is when Worker began to refuse every claim with Resyncing, or
	// zero, and resyncLimit is how long that holds a new pod back.
	resyncing   time.Time
	resyncLimit time.Duration
	// settleLimit is how long claims that are neither configured nor refused
	// hold a new pod back, settleTimeout unless a test shortens it.
	settleLimit time.Duration
	// callLimit bounds one claim call, callTimeout unless a test shortens it.
	callLimit time.Duration
	now       func() time.Time

	// notReady is why the manager is not ready, or nil once it has been.
	// Ready reads it without mu, which Sync holds across calls to Worker.
	notReady atomic.Pointer[string]
}

// callTimeout bounds one claim call with its retries, so that a claim Worker
// cannot serve holds up the others for a short time only.
const callTimeout = 5 * time.Second

// settleTimeout bounds how long a new pod waits for claims that are neither
// configured nor refused, so that one VPC cannot keep it from the others.
const settleTimeout = 30 * time.Second

// defaultResyncLimit bounds how long a new pod waits while Worker refuses every
// claim with Resyncing. That is almost always the node, and a restarted Worker
// needs time to clear it, but with one VPC it can also be that VPC only.
const defaultResyncLimit = 5 * time.Minute

// errNoAnswer is returned for a call Worker did not answer. One such call can be
// about its claim only; when no call is answered, it is about Worker.
var errNoAnswer = errors.New("no answer from Galactic Worker")

// NewClaims returns a claim manager for node.
func NewClaims(client ClaimClient, inputs ClaimInputs, link PodLink, node string, m *ClaimMetrics) *Claims {
	c := &Claims{client: client, inputs: inputs, link: link, node: node, metrics: m,
		log:    slog.Default().With("component", "worker-claims"),
		claims: map[string]*claimState{}, observed: map[string]*workerv1alpha1.ClaimStatus{},
		loaded: -1, now: time.Now, resyncLimit: defaultResyncLimit, settleLimit: settleTimeout,
		callLimit: callTimeout}
	c.setNotReady("no pass over the Worker claims has completed yet")
	c.checkLeftoversLocked()
	return c
}

func (c *Claims) setNotReady(why string) { c.notReady.Store(&why) }

// SetResyncLimit replaces how long a Worker that refuses every claim with
// Resyncing holds a new pod back.
func (c *Claims) SetResyncLimit(d time.Duration) { c.resyncLimit = d }

// SetSettleTimeout replaces how long claims that are neither configured nor
// refused hold a new pod back.
func (c *Claims) SetSettleTimeout(d time.Duration) { c.settleLimit = d }

// SetCallTimeout replaces how long one claim call, with its retries, may take.
func (c *Claims) SetCallTimeout(d time.Duration) { c.callLimit = d }

// SetNodeFault records why no claim can work on this node, or "" when nothing
// stands in the way. It keeps a manager that has claims to make, and is not
// ready yet, from becoming so.
func (c *Claims) SetNodeFault(why string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nodeFault = why
}

// Observe records a status snapshot from Worker's Observe stream, which
// lists every claim of the caller, including those an earlier sidecar
// container of this pod made.
func (c *Claims) Observe(st *workerv1alpha1.ClaimStatus) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.observeLocked(st)
	if !c.passed {
		c.checkLeftoversLocked()
	}
}

func (c *Claims) observeLocked(st *workerv1alpha1.ClaimStatus) {
	vpc := st.GetKey().GetVpc()
	if st.GetReleased() {
		delete(c.observed, vpc)
	} else {
		c.observed[vpc] = st
	}
	if s := c.claims[vpc]; s != nil && sameKey(s.key, st.GetKey()) {
		if st.GetReleased() {
			// Worker removed the claim, for example when its lease
			// expired: the next pass requests it again.
			s.status, s.gen, s.spec = nil, 0, nil
			return
		}
		if st.GetGeneration() >= s.gen {
			s.status = st
		}
	}
}

// Sync makes the claims match the inputs and wires every claim's pod end. The
// manager is ready once each claim's pod end is configured or Worker has refused
// the claim. A claim that is neither holds it back for settleTimeout only: one
// VPC must not keep the proxy from the others. What concerns the node or the
// proxy itself holds it back for as long as it lasts: Worker does not answer or
// lacks a capability, or another pod of the proxy still holds a claim. A Worker
// that is resyncing every claim holds it back for resyncLimit.
func (c *Claims) Sync(ctx context.Context) error {
	atts, err := c.inputs.Attachments(ctx)
	if err != nil {
		return fmt.Errorf("read the proxy's attachments: %w", err)
	}
	backends, err := c.inputs.Backends(ctx)
	if err != nil {
		return fmt.Errorf("read backends: %w", err)
	}
	want := desiredClaims(c.node, atts, backends)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.passed = true
	decided, errs := c.applyLocked(ctx, want)
	for vpc, s := range c.claims {
		c.wireLocked(vpc, s)
	}
	c.reportLocked()
	c.updateReadyLocked(want, decided)
	if err := c.recordLocked(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// recordLocked records, for a later container of this pod, how many claims are in
// place once the manager is ready. A claim Worker refuses to change still counts,
// because its last accepted generation is in place, and one that never was in
// place does not. Neither does one Worker has yet to reconcile, so that one VPC's
// claim does not keep the others from being recorded.
func (c *Claims) recordLocked() error {
	if c.notReady.Load() != nil {
		return nil
	}
	n := 0
	for _, s := range c.claims {
		if s.status == nil {
			continue
		}
		last := &claimState{gen: s.status.GetGeneration(), status: s.status, wired: s.wired}
		if state, _ := claimStateOf(last); state == ClaimReady {
			n++
		}
	}
	if n == c.loaded {
		return nil
	}
	if err := c.link.SetLoaded(n); err != nil {
		return fmt.Errorf("record that the claims are in place: %w", err)
	}
	c.loaded = n
	return nil
}

// applyLocked requests, updates and releases claims so that they match want. It
// returns whether Worker decided on any of the claims in want, or had none to
// decide on, and gives up early when it answers none of the calls.
func (c *Claims) applyLocked(ctx context.Context, want map[string]wantedClaim) (bool, []error) {
	var errs []error
	decided, noAnswer := len(want) == 0, 0
	for vpc, w := range want {
		err := c.ensureLocked(ctx, vpc, w)
		if err != nil {
			errs = append(errs, err)
		}
		switch {
		case errors.Is(err, errNoAnswer):
			noAnswer++
		case workerclient.Reason(err) != workerv1alpha1.ReasonResyncing:
			decided = true
		}
		if noAnswer == 2 && noAnswer == len(errs) && !decided {
			return false, errs
		}
	}
	if noAnswer > 0 && noAnswer == len(want) {
		return false, errs
	}
	for vpc, s := range c.claims {
		if _, ok := want[vpc]; !ok {
			if err := c.releaseLocked(ctx, s.key, s.gen); err != nil {
				errs = append(errs, err)
				continue
			}
			delete(c.claims, vpc)
		}
	}
	// A claim an earlier container made that is no longer wanted.
	for vpc, st := range c.observed {
		if _, ok := want[vpc]; ok {
			continue
		}
		if _, ok := c.claims[vpc]; ok {
			continue
		}
		if err := c.releaseLocked(ctx, st.GetKey(), st.GetGeneration()); err != nil {
			errs = append(errs, err)
			continue
		}
		delete(c.observed, vpc)
	}
	return decided, errs
}

// updateReadyLocked makes the manager ready after a pass over want, if it can
// be. decided is applyLocked's result.
func (c *Claims) updateReadyLocked(want map[string]wantedClaim, decided bool) {
	if c.notReady.Load() == nil {
		return
	}
	var unsettled []string
	hold, resyncing := "", 0
	for vpc := range want {
		s := c.claims[vpc]
		if s != nil && s.refused == workerv1alpha1.ReasonResyncing {
			resyncing++
		}
		if s != nil && s.refused == workerv1alpha1.ReasonClaimHeldByAnotherPod {
			hold = "another pod of the proxy still holds the claim for VPC " + vpc
		}
		if s == nil || !s.settled() {
			unsettled = append(unsettled, vpc)
		}
	}
	switch {
	case decided || resyncing < len(want):
		c.resyncing = time.Time{}
	case c.resyncing.IsZero():
		c.resyncing = c.now()
	}
	resynced := !c.resyncing.IsZero() && c.now().Sub(c.resyncing) >= c.resyncLimit
	switch {
	case len(want) > 0 && c.nodeFault != "":
		hold = c.nodeFault
	case !decided && !resynced:
		hold = "Galactic Worker does not answer, or is resyncing"
	}
	if hold != "" {
		c.settling = time.Time{}
		c.setNotReady(hold)
		return
	}
	if c.settling.IsZero() {
		c.settling = c.now()
	}
	if len(unsettled) > 0 && !resynced && c.now().Sub(c.settling) < c.settleLimit {
		sort.Strings(unsettled)
		c.setNotReady("waiting for the claims of VPCs " + strings.Join(unsettled, ", "))
		return
	}
	c.notReady.Store(nil)
	c.log.Info("ready", "vpcs", len(want), "unsettled", unsettled)
}

// settled reports whether a new pod need not wait for s: its pod end is
// configured, or Worker has refused the claim for a reason that waiting is not
// expected to lift.
func (s *claimState) settled() bool {
	if s.wired {
		return true
	}
	switch s.refused {
	case "", workerv1alpha1.ReasonResyncing:
		return false
	case workerv1alpha1.ReasonClaimExists, workerv1alpha1.ReasonGenerationConflict,
		workerv1alpha1.ReasonStaleGeneration, workerv1alpha1.ReasonClaimNotFound:
		// This container does not know the claim's generation yet. Once
		// Observe reports it, the next call says whether another pod holds
		// the claim.
		return false
	}
	return !s.unanswered
}

// wantedClaim is the claim desiredClaims computes for one VPC.
type wantedClaim struct {
	key      *workerv1alpha1.ClaimKey
	spec     *workerv1alpha1.ClaimSpec
	gateway  []netip.Addr
	backends map[string][]netip.Addr
}

// desiredClaims computes one claim per VPC that has both a proxy attachment
// and a backend. Worker refuses a claim without destinations, and a VPC
// without a proxy attachment has no gateway address to send from. When the
// proxy has several attachments in a VPC on this node, the one with the
// lowest UID is used.
func desiredClaims(node string, atts []ProxyAttachment, backends []BackendAttachment) map[string]wantedClaim {
	byVPC := map[string]ProxyAttachment{}
	for _, a := range atts {
		if prev, ok := byVPC[a.VPC]; !ok || a.UID < prev.UID {
			byVPC[a.VPC] = a
		}
	}
	out := map[string]wantedClaim{}
	for _, b := range backends {
		a, ok := byVPC[b.VPC]
		if !ok || b.UID == "" {
			continue
		}
		w, ok := out[b.VPC]
		if !ok {
			w = wantedClaim{key: &workerv1alpha1.ClaimKey{Node: node, Vpc: b.VPC, AttachmentUid: a.UID},
				gateway: slices.Clone(a.Addresses), backends: map[string][]netip.Addr{}}
		}
		if b.Address.IsValid() && !slices.Contains(w.backends[b.UID], b.Address) {
			w.backends[b.UID] = append(w.backends[b.UID], b.Address)
		}
		if _, ok := w.backends[b.UID]; !ok {
			w.backends[b.UID] = nil
		}
		out[b.VPC] = w
	}
	for vpc, w := range out {
		uids := make([]string, 0, len(w.backends))
		for uid := range w.backends {
			uids = append(uids, uid)
		}
		sort.Strings(uids)
		spec := &workerv1alpha1.ClaimSpec{Handoff: workerv1alpha1.Handoff_HANDOFF_SOCKET,
			Mode: workerv1alpha1.Mode_MODE_AUTO}
		for _, uid := range uids {
			spec.Destinations = append(spec.Destinations, &workerv1alpha1.Destination{
				Target: &workerv1alpha1.Destination_Attachment{Attachment: &workerv1alpha1.AttachmentRef{Uid: uid}}})
		}
		w.spec = spec
		out[vpc] = w
	}
	return out
}

// ensureLocked requests or updates vpc's claim to w.
func (c *Claims) ensureLocked(ctx context.Context, vpc string, w wantedClaim) error {
	s := c.claims[vpc]
	if s != nil && !sameKey(s.key, w.key) {
		// The proxy's attachment in the VPC changed: the old claim goes.
		if err := c.releaseLocked(ctx, s.key, s.gen); err != nil {
			return err
		}
		s = nil
	}
	if s == nil {
		s = &claimState{key: w.key}
		c.claims[vpc] = s
	}
	if s.gen == 0 {
		if st := c.observed[vpc]; st != nil && sameKey(st.GetKey(), w.key) {
			// A claim this container did not make: an earlier container of
			// this pod, or the proxy's previous pod, made it.
			s.gen, s.status = st.GetGeneration(), st
		}
	}
	s.gateway, s.backends = w.gateway, w.backends

	cctx, cancel := context.WithTimeout(ctx, c.callLimit)
	defer cancel()
	var st *workerv1alpha1.ClaimStatus
	var err error
	op := ""
	switch {
	case s.gen == 0:
		op = "request"
		st, err = c.client.Request(cctx, w.key, 1, w.spec)
		if err == nil {
			s.gen = 1
		}
	case s.spec == nil || !proto.Equal(s.spec, w.spec) || s.refused != "":
		// Also retried after a refusal, such as while the proxy's previous
		// pod still holds the claim: the same generation would be a no-op.
		op = "update"
		st, err = c.client.Update(cctx, w.key, s.gen+1, w.spec)
		if err == nil {
			s.gen++
		}
	default:
		// Re-assert the claim each pass. Worker answers a repeated
		// Request at the current generation and spec with the claim's
		// status and changes nothing, and recreates a claim it lost, as
		// after a lease expiry the Observe stream did not report.
		op = "reassert"
		st, err = c.client.Request(cctx, w.key, s.gen, w.spec)
	}
	c.metrics.operation(op, err)
	if err != nil {
		reason := workerclient.Reason(err)
		if reason == "" {
			reason = status.Code(err).String()
		}
		s.refused, s.unanswered = reason, unanswered(err)
		switch reason {
		case workerv1alpha1.ReasonClaimNotFound:
			// Updated a claim Worker no longer has: request it anew.
			s.gen, s.spec, s.status = 0, nil, nil
		case workerv1alpha1.ReasonClaimHeldByAnotherPod:
			s.accepted = false
		case workerv1alpha1.ReasonClaimExists, workerv1alpha1.ReasonGenerationConflict,
			workerv1alpha1.ReasonStaleGeneration:
			// The claim exists at a generation this container does not
			// know; Observe reports it.
			if ob := c.observed[vpc]; ob != nil && sameKey(ob.GetKey(), w.key) {
				s.gen = ob.GetGeneration()
			}
		}
		return callError(op, vpc, err)
	}
	if op != "reassert" {
		c.log.Info("Worker accepted the claim", "operation", op, "vpc", vpc, "attachment", w.key.GetAttachmentUid(),
			"generation", s.gen, "destinations", len(w.spec.GetDestinations()))
	}
	s.refused, s.unanswered, s.accepted = "", false, true
	s.spec = proto.Clone(w.spec).(*workerv1alpha1.ClaimSpec)
	if st != nil {
		s.status = st
	}
	return nil
}

// callError describes a failed call, wrapping errNoAnswer when Worker did not
// answer it.
func callError(op, vpc string, err error) error {
	if unanswered(err) {
		return fmt.Errorf("%s claim for VPC %s: %w: %w", op, vpc, errNoAnswer, err)
	}
	return fmt.Errorf("%s claim for VPC %s: %w", op, vpc, err)
}

// unanswered reports whether err means that Worker did not answer: it carries
// none of Worker's reasons, or says that Worker is stopping.
func unanswered(err error) bool {
	switch workerclient.Reason(err) {
	case "":
	case workerv1alpha1.ReasonShuttingDown:
		return true
	default:
		return false
	}
	code := status.Code(err)
	return code == codes.Unavailable || code == codes.DeadlineExceeded || errors.Is(err, context.DeadlineExceeded)
}

// releaseLocked releases the claim key at gen. A claim Worker no longer has
// is released already.
func (c *Claims) releaseLocked(ctx context.Context, key *workerv1alpha1.ClaimKey, gen uint64) error {
	if gen == 0 {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, c.callLimit)
	defer cancel()
	_, err := c.client.Release(cctx, key, gen)
	c.metrics.operation("release", err)
	if err != nil && status.Code(err) != codes.NotFound {
		return callError("release", key.GetVpc(), err)
	}
	return nil
}

// ReleaseAll releases every claim, so the proxy's next pod can take the
// routed links over at once instead of after this pod is gone.
func (c *Claims) ReleaseAll(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var errs []error
	for vpc, s := range c.claims {
		if err := c.releaseLocked(ctx, s.key, s.gen); err != nil {
			errs = append(errs, err)
			continue
		}
		delete(c.claims, vpc)
	}
	return errors.Join(errs...)
}

// wireLocked configures the pod end of s's routed link from its status. A
// refused call changes nothing in Worker, so the link it made for the last
// accepted generation still serves and is kept configured.
func (c *Claims) wireLocked(vpc string, s *claimState) {
	st := s.status
	if s.wired && st != nil && len(st.GetHandoffInterfaces()) == 0 && st.GetObservedGeneration() < st.GetGeneration() {
		// Worker accepted an update and has not reconciled it yet. It reports
		// the link again once it has, and leaves it in place meanwhile.
		return
	}
	s.wired, s.wireErr = false, nil
	if st == nil || !s.accepted {
		return
	}
	var podEnd string
	var hostLL netip.Addr
	for _, h := range st.GetHandoffInterfaces() {
		switch h.GetRole() {
		case workerv1alpha1.HandoffRolePod:
			podEnd = h.GetName()
		case workerv1alpha1.HandoffRoleHost:
			if a, err := netip.ParseAddr(h.GetLinkLocal()); err == nil {
				hostLL = a
			}
		}
	}
	if podEnd == "" || !hostLL.IsValid() {
		s.wireErr = errors.New("the routed link's ends are not reported yet")
		return
	}
	var local []netip.Addr
	for _, d := range st.GetDestinations() {
		uid := d.GetDestination().GetAttachment().GetUid()
		if d.GetResolved() && d.GetMode() == workerv1alpha1.Mode_MODE_LOCAL {
			local = append(local, s.backends[uid]...)
		}
	}
	slices.SortFunc(local, func(a, b netip.Addr) int { return a.Compare(b) })
	local = slices.Compact(local)
	if err := c.link.Configure(vpc, podEnd, s.gateway, hostLL, local); err != nil {
		s.wireErr = err
		switch {
		case !errors.Is(err, errVRFMissing):
			c.log.Error("configure the routed link's pod end", "vpc", vpc, "link", podEnd, "error", err)
		case !s.vrfMissingLogged:
			// With in-pod encapsulation the Store creates the VRF with the
			// VPC's first route; say once that the pod end waits for it.
			s.vrfMissingLogged = true
			c.log.Info("the routed link's pod end waits for the VPC's VRF", "vpc", vpc, "link", podEnd)
		}
		return
	}
	if s.podEnd != podEnd || s.hostLL != hostLL || !slices.Equal(s.localSet, local) {
		c.log.Info("configured the routed link's pod end", "vpc", vpc, "link", podEnd,
			"localBackends", len(local))
	}
	s.wired, s.podEnd, s.hostLL, s.localSet, s.vrfMissingLogged = true, podEnd, hostLL, local, false
}

// claimStateOf returns the worker_claims state and reason of s.
func claimStateOf(s *claimState) (string, string) {
	switch {
	case s.refused != "":
		return ClaimRefused, s.refused
	case s.status == nil || s.status.GetObservedGeneration() < s.gen:
		return ClaimPending, ""
	case !s.wired:
		reason := ReasonPodEndNotConfigured
		if errors.Is(s.wireErr, errVRFMissing) {
			reason = ReasonVRFMissing
		}
		return ClaimNotWired, reason
	}
	for _, cond := range s.status.GetConditions() {
		if cond.GetType() == workerv1alpha1.ConditionReady &&
			cond.GetStatus() != workerv1alpha1.ConditionStatus_CONDITION_STATUS_TRUE {
			return ClaimPending, cond.GetReason()
		}
	}
	return ClaimReady, ""
}

// reportLocked publishes the claims' states and their destinations' modes.
func (c *Claims) reportLocked() {
	if c.metrics == nil {
		return
	}
	states := map[[2]string]int{}
	modes := map[string]int{}
	for _, s := range c.claims {
		st, reason := claimStateOf(s)
		states[[2]string{st, reason}]++
		if s.status == nil {
			continue
		}
		for _, d := range s.status.GetDestinations() {
			switch {
			case !d.GetResolved():
				modes["unresolved"]++
			case d.GetMode() == workerv1alpha1.Mode_MODE_LOCAL:
				modes["local"]++
			default:
				modes["fabric"]++
			}
		}
	}
	c.metrics.setClaims(states, modes)
}

// Ready returns nil once a new pod need not wait for any claim, as Sync decides,
// or once the claims an earlier container of the pod left are in place, and from
// then on. It never waits for a call to Worker.
func (c *Claims) Ready() error {
	if why := c.notReady.Load(); why != nil {
		return errors.New(*why)
	}
	return nil
}

// checkLeftoversLocked makes the manager ready before its first pass if what an
// earlier container of this pod left allows it.
func (c *Claims) checkLeftoversLocked() {
	if c.notReady.Load() == nil {
		return
	}
	if err := c.leftoversReadyLocked(); err != nil {
		c.setNotReady(err.Error())
		return
	}
	c.notReady.Store(nil)
}

// leftoversReadyLocked returns nil when an earlier container of this pod was
// ready, and Worker reports as many claims ready with their pod end configured
// in this pod as that container last had. Fewer means that Worker has not
// reported them all yet, or that they were released or withdrawn since. Claims
// of the proxy's other pods do not count, because their pod ends are not here.
func (c *Claims) leftoversReadyLocked() error {
	want, ok := c.link.Loaded()
	if !ok {
		return errors.New("the Worker claims have not been synced yet")
	}
	have := 0
	for vpc, st := range c.observed {
		s := &claimState{gen: st.GetGeneration(), status: st}
		for _, h := range st.GetHandoffInterfaces() {
			if h.GetRole() == workerv1alpha1.HandoffRolePod {
				s.wired = c.link.Configured(vpc, h.GetName())
			}
		}
		if state, _ := claimStateOf(s); state == ClaimReady {
			have++
		}
	}
	if have < want {
		return fmt.Errorf("the Worker claims have not been synced yet, and %d of the %d an earlier container had "+
			"are in place", have, want)
	}
	return nil
}

func sameKey(a, b *workerv1alpha1.ClaimKey) bool {
	return a.GetNode() == b.GetNode() && a.GetVpc() == b.GetVpc() && a.GetAttachmentUid() == b.GetAttachmentUid()
}
