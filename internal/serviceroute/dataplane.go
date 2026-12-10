//go:build linux

// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package serviceroute

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"

	api "go.datum.net/galactic/api/network/v1alpha1"
	"go.datum.net/galactic/internal/plumbing/ebpf/attach"
	"go.datum.net/galactic/internal/plumbing/ebpf/prog"
	"go.datum.net/galactic/internal/plumbing/ebpf/serviceroutemap"
)

type routeRef struct {
	ingressIfindex          uint32
	address                 string
	backendAddress          string
	targetIfindex           uint32
	mode                    RouteIntentKind
	protocol                uint8
	port                    uint16
	grantID                 ServiceGrantID
	targetSID               [16]byte
	consumerToken           uint64
	producerToken           uint64
	authorizationValidUntil int64
}

type accessRef struct {
	ingressIfindex   uint32
	address          string
	protocol         uint8
	port             uint16
	attachmentToken  uint64
	markerDirections uint8
}

type accessKey struct {
	ingressIfindex uint32
	address        string
	protocol       uint8
	port           uint16
}

type accessState struct {
	token                   uint64
	regular, request, reply int
}

type denyRef struct {
	ingressIfindex   uint32
	address          string
	attachmentToken  uint64
	markerDirections uint8
}

type denyKey struct {
	ingressIfindex uint32
	address        string
}

type denyState struct {
	token          uint64
	request, reply int
}

type appliedEntry struct {
	route  *routeRef
	access *accessRef
	grant  *grantRef
	deny   *denyRef
	set    *setRef
}

// setRef is a LocalSet route's producer set, under the route's key.
type setRef struct {
	ingressIfindex uint32
	address        string
	protocol       uint8
	port           uint16
	count          int
	members        [serviceroutemap.MaxProducers]serviceroutemap.ProducerMember
}

// setState is every applied ref of one producer set key, oldest first. The
// newest one is in the map: an intent that replaces another is applied before
// the old one is removed, so its set must win, and removing the newer one
// first puts the older one back.
type setState struct {
	refs []setRef
}

type grantRef struct {
	producerIfindex         uint32
	address                 string
	frontendAddress         string
	protocol                uint8
	port                    uint16
	grantID                 ServiceGrantID
	consumerSID             [16]byte
	producerToken           uint64
	authorizationValidUntil int64
}

type routeState struct {
	count int
	ref   routeRef
}

// EBPFRouteProgrammer writes the complete private-service path into pinned
// TC-eBPF maps. It creates no Linux route: consumers continue to use only their
// ordinary default gateway, and usid_egress redirects authorized packets.
type EBPFRouteProgrammer struct {
	PinDir string

	mu                     sync.Mutex
	tables                 *serviceroutemap.Tables
	mapHandles             []*ebpf.Map
	mapIDs                 mapSetIDs
	mapIDsValid            bool
	routeRefs              map[string]routeState
	accessRefs             map[accessKey]accessState
	denyRefs               map[denyKey]denyState
	grantRefs              map[grantRef]int
	setRefs                map[string]setState
	appliedRefs            map[string][][]appliedEntry
	desiredIntents         map[string][]RouteIntent
	pendingRollbacks       map[string][]appliedEntry
	policyFinalized        bool
	syncFailures           int
	failedMutations        map[string]struct{}
	generationIncomplete   bool
	generationWasFinalized bool
	// inheritedGate holds an open gate left by a previous process's finalized
	// generation, kept open until this process finalizes or a mutation fails.
	// Only a finalizing router opens the gate, so an open gate on a map set
	// this process has not finalized is always inherited.
	inheritedGate bool
	// producerIncarnations holds, by producer interface name, the identity
	// token producerSet last saw and when it first saw it replace another.
	producerIncarnations map[string]producerIncarnation

	// These hooks keep map replacement and interface recreation tests
	// deterministic without requiring a privileged kernel eBPF setup.
	openMapSetFn  func(string) (*serviceroutemap.Tables, []*ebpf.Map, mapSetIDs, error)
	readMapIDsFn  func(string) (mapSetIDs, error)
	targetIndexFn func(string) (uint32, error)
	nowFn         func() time.Time
	// edgeLinkFn and serviceGuardedFn read an edge link and whether its
	// service classifier enforces the edge checks; nil uses the kernel.
	edgeLinkFn       func(int) (netlink.Link, error)
	serviceGuardedFn func(pinDir, ifaceName string) (bool, error)
	// unguardedEdgeLinks names the edge links already logged as refused, so
	// each repair pass does not log them again.
	unguardedEdgeLinks map[string]struct{}
	// heldEdgeGrants names, by intent key, the edge intents whose grant is
	// withheld because their link's service classifier is unguarded. A key
	// counts only while it is still desired.
	heldEdgeGrants map[string]struct{}
}

// producerIncarnation is one producer interface's current identity token,
// when producerSet last saw it, and when producerSet last saw the token it
// replaced. predecessorSeen is zero for a token seen first, as after a router
// restart.
type producerIncarnation struct {
	token           uint64
	lastSeen        time.Time
	predecessorSeen time.Time
}

// Initialize opens the pinned maps without deleting state left by the running
// datapath. It also repairs entries whose interface names now resolve to new
// ifindexes. Apply initializes lazily so startup ordering remains tolerant.
//
// A restarted router that finds the gate open keeps serving the previous
// process's finalized generation until its own startup sync finalizes, so
// persistent access survives a restart while the API is unreachable. Kernel
// deadlines still bound time-limited access, and identity tokens fence
// recycled interfaces. A gate found closed stays closed.
func (p *EBPFRouteProgrammer) Initialize() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if err := p.ensureOpen(); err != nil {
		return err
	}
	if p.policyFinalized {
		return nil
	}
	// An inherited gate stays open only while this process rebuilds
	// cleanly. A failure whose close did not take is retried here, before
	// the failure state resets.
	if !p.inheritedGate || p.syncFailures != 0 || len(p.pendingRollbacks) != 0 {
		if err := p.closeGate(); err != nil {
			return err
		}
	}
	p.syncFailures = 0
	p.failedMutations = make(map[string]struct{})
	return nil
}

// closeGate closes the node's service policy gate, ending any inherited one.
func (p *EBPFRouteProgrammer) closeGate() error {
	if err := p.tables.SetPolicyEnabled(false); err != nil {
		return err
	}
	p.inheritedGate = false
	return nil
}

func (p *EBPFRouteProgrammer) Apply(intent RouteIntent) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if err := p.ensureOpen(); err != nil {
		return err
	}
	// An interface that is not on this node yet, or not registered yet, holds
	// the intent with nothing installed: repairDesired installs it when the
	// interface appears.
	entries, err := p.recoverableEntries(intent)
	if err != nil {
		return err
	}

	key := intentKey(intent)
	if err := p.retryRollback(key); err != nil {
		return fmt.Errorf("retry prior service route rollback: %w", err)
	}
	p.clearSyncFailure(key)
	applied := make([]appliedEntry, 0, len(entries))
	for _, entry := range entries {
		if err := p.acquire(entry); err != nil {
			var rollbackErrs []error
			for index := len(applied) - 1; index >= 0; index-- {
				if rollbackErr := p.release(applied[index]); rollbackErr != nil {
					p.pendingRollbacks[key] = append(p.pendingRollbacks[key], applied[index])
					rollbackErrs = append(rollbackErrs, rollbackErr)
				}
			}
			if len(rollbackErrs) != 0 {
				p.markSyncFailure(key)
			}
			return errors.Join(err, errors.Join(rollbackErrs...))
		}
		applied = append(applied, entry)
	}
	p.appliedRefs[key] = append(p.appliedRefs[key], applied)
	p.desiredIntents[key] = append(p.desiredIntents[key], cloneRouteIntent(intent))
	return nil
}

// Holding reports whether any of intents is held with nothing installed
// because its interface is missing or has no attachment identity yet. The CNI
// writes an interface's identity after the interface appears, with no
// interface event of its own, so a caller rechecks a policy that holds one.
func (p *EBPFRouteProgrammer) Holding(intents []RouteIntent) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, intent := range intents {
		key := intentKey(intent)
		if len(p.desiredIntents[key]) == 0 {
			continue
		}
		for _, applied := range p.appliedRefs[key] {
			if len(applied) == 0 {
				return true
			}
		}
	}
	return false
}

func (p *EBPFRouteProgrammer) Remove(intent RouteIntent) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if err := p.ensureOpen(); err != nil {
		return err
	}
	p.forgetUnguardedEdgeLink(intent)
	key := intentKey(intent)
	if err := p.retryRollback(key); err != nil {
		p.markSyncFailure(key)
		return fmt.Errorf("retry prior service route rollback: %w", err)
	}
	sets := p.appliedRefs[key]
	if len(sets) == 0 {
		return nil
	}
	entries := sets[len(sets)-1]
	remaining := make([]appliedEntry, 0, len(entries))
	var errs []error
	for index := len(entries) - 1; index >= 0; index-- {
		if err := p.release(entries[index]); err != nil {
			errs = append(errs, err)
			remaining = append(remaining, entries[index])
		}
	}
	if len(remaining) != 0 {
		p.markSyncFailure(key)
		sets[len(sets)-1] = remaining
		p.appliedRefs[key] = sets
		return errors.Join(errs...)
	}
	if len(sets) == 1 {
		delete(p.appliedRefs, key)
		delete(p.desiredIntents, key)
	} else {
		p.appliedRefs[key] = sets[:len(sets)-1]
		desired := p.desiredIntents[key]
		p.desiredIntents[key] = desired[:len(desired)-1]
	}
	p.clearSyncFailure(key)
	return errors.Join(errs...)
}

// forgetUnguardedEdgeLink drops the logged-once mark for a removed edge
// intent, so a later unguarded state on the same device logs again.
func (p *EBPFRouteProgrammer) forgetUnguardedEdgeLink(intent RouteIntent) {
	if intent.ConsumerEdgeAlias != "" {
		delete(p.unguardedEdgeLinks, intent.ConsumerDevice)
	}
}

func (p *EBPFRouteProgrammer) Cleanup(intent RouteIntent) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.ensureOpen(); err != nil {
		return err
	}
	p.forgetUnguardedEdgeLink(intent)
	if err := p.retryRollback(intentKey(intent)); err != nil {
		return fmt.Errorf("retry prior service route rollback: %w", err)
	}
	p.clearSyncFailure(intentKey(intent))
	return nil
}

// Finalize removes policy entries that were not adopted from a complete
// cache-synchronized desired snapshot. It never removes reverse-flow state.
func (p *EBPFRouteProgrammer) Finalize() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if err := p.ensureOpen(); err != nil {
		return err
	}
	return p.finalizeLocked()
}

// finalizeLocked sweeps and opens the gate on a complete generation. If it
// cannot, an inherited gate closes: the previous generation is trusted only
// until this process can replace it.
func (p *EBPFRouteProgrammer) finalizeLocked() error {
	err := p.finalizeGeneration()
	if err != nil && p.inheritedGate {
		return errors.Join(err, p.closeGate())
	}
	return err
}

func (p *EBPFRouteProgrammer) finalizeGeneration() error {
	if p.syncFailures != 0 || len(p.pendingRollbacks) != 0 {
		return fmt.Errorf("service route generation has %d failed mutations and %d pending rollbacks",
			p.syncFailures, len(p.pendingRollbacks))
	}
	snapshot := serviceroutemap.PolicySnapshot{
		Routes:       make([]serviceroutemap.RouteIdentity, 0, len(p.routeRefs)),
		Access:       make([]serviceroutemap.AccessIdentity, 0, len(p.accessRefs)),
		RemoteGrants: make([]serviceroutemap.RemoteGrantIdentity, 0, len(p.grantRefs)),
		Deny:         make([]serviceroutemap.DenyIdentity, 0, len(p.denyRefs)),
	}
	for _, state := range p.routeRefs {
		if state.count == 0 {
			continue
		}
		snapshot.Routes = append(snapshot.Routes, serviceroutemap.RouteIdentity{
			IngressIfindex: state.ref.ingressIfindex,
			Address:        net.ParseIP(state.ref.address),
			Protocol:       state.ref.protocol,
			Port:           state.ref.port,
		})
	}
	for access, state := range p.accessRefs {
		if accessStateCount(state) == 0 {
			continue
		}
		snapshot.Access = append(snapshot.Access, serviceroutemap.AccessIdentity{
			IngressIfindex: access.ingressIfindex,
			Address:        net.ParseIP(access.address),
			Protocol:       access.protocol,
			Port:           access.port,
		})
	}
	for deny, state := range p.denyRefs {
		if denyStateCount(state) == 0 {
			continue
		}
		snapshot.Deny = append(snapshot.Deny, serviceroutemap.DenyIdentity{
			IngressIfindex: deny.ingressIfindex, Address: net.ParseIP(deny.address),
		})
	}
	for _, state := range p.setRefs {
		if len(state.refs) == 0 {
			continue
		}
		ref := state.refs[len(state.refs)-1]
		snapshot.ProducerSets = append(snapshot.ProducerSets, serviceroutemap.RouteIdentity{
			IngressIfindex: ref.ingressIfindex, Address: net.ParseIP(ref.address),
			Protocol: ref.protocol, Port: ref.port,
		})
	}
	for grant, count := range p.grantRefs {
		if count == 0 {
			continue
		}
		snapshot.RemoteGrants = append(snapshot.RemoteGrants, serviceroutemap.RemoteGrantIdentity{
			ProducerIfindex: grant.producerIfindex,
			Address:         net.ParseIP(grant.address),
			Protocol:        grant.protocol,
			Port:            grant.port,
			GrantID:         [16]byte(grant.grantID),
		})
	}
	if err := p.tables.SweepPolicy(snapshot); err != nil {
		return err
	}
	if err := p.tables.SetPolicyEnabled(true); err != nil {
		return err
	}
	p.policyFinalized = true
	p.inheritedGate = false
	return nil
}

func (p *EBPFRouteProgrammer) ensureOpen() error {
	if p.tables != nil {
		changed, err := p.mapSetChanged()
		if err != nil {
			return err
		}
		if !changed {
			return p.repairDesired()
		}
		p.closeHandles()
	}
	tables, handles, ids, err := p.openMapSet(p.pinDir())
	if err != nil {
		return err
	}
	p.tables = tables
	p.mapHandles = handles
	p.mapIDs = ids
	p.mapIDsValid = true
	p.routeRefs = make(map[string]routeState)
	p.accessRefs = make(map[accessKey]accessState)
	p.denyRefs = make(map[denyKey]denyState)
	p.grantRefs = make(map[grantRef]int)
	p.setRefs = make(map[string]setState)
	p.appliedRefs = make(map[string][][]appliedEntry)
	p.pendingRollbacks = make(map[string][]appliedEntry)
	p.failedMutations = make(map[string]struct{})
	p.syncFailures = 0
	if !p.policyFinalized {
		// Read the gate of every map set this process opens before
		// finalizing. A compatible datapath reload keeps the pinned gate, so
		// a generation inherited before the reload stays inherited after it.
		enabled, err := p.tables.PolicyEnabled()
		if err != nil {
			p.closeHandles()
			return err
		}
		p.inheritedGate = enabled
	}
	if p.desiredIntents == nil {
		p.desiredIntents = make(map[string][]RouteIntent)
		return nil
	}
	restorePolicy := p.policyFinalized || (p.generationIncomplete && p.generationWasFinalized)
	expired := p.expiredDesiredKeys(time.Now())
	if len(expired) != 0 {
		// A replacement map set can still contain pinned rows from an expired
		// authorization. Never replay or sweep those rows while serving them.
		if err := p.closeGate(); err != nil {
			p.closeHandles()
			return err
		}
		p.pruneDesiredKeys(expired)
	}
	if err := p.rebuildDesired(); err != nil {
		p.closeHandles()
		return err
	}
	if restorePolicy {
		if err := p.finalizeLocked(); err != nil {
			return err
		}
	}
	p.generationIncomplete = false
	p.generationWasFinalized = false
	return nil
}

// serviceRouteMapNames is the policy map set galactic-cni drains and fences
// identity tokens by, so the two sides agree on what holds authorization.
var serviceRouteMapNames = prog.ServicePolicyMapNames

// optionalServiceRouteMap reports whether an older datapath may lack the map.
func optionalServiceRouteMap(name string) bool {
	return name == serviceroutemap.ServicePeerMapName || name == serviceroutemap.ServiceProducerSetMapName ||
		name == serviceroutemap.ServiceRemoteTargetMapName
}

// mapSetIDs holds the kernel IDs of serviceRouteMapNames, in that order. An
// optional map's ID is zero while the datapath has none, so its creation
// reads as a map set change and reopens every map.
type mapSetIDs [len(serviceRouteMapNames)]ebpf.MapID

func (p *EBPFRouteProgrammer) mapSetChanged() (bool, error) {
	if !p.mapIDsValid {
		return true, nil
	}
	ids, err := p.readMapIDs(p.pinDir())
	if err != nil {
		return false, err
	}
	return ids != p.mapIDs, nil
}

func (p *EBPFRouteProgrammer) openMapSet(pinDir string) (*serviceroutemap.Tables, []*ebpf.Map, mapSetIDs, error) {
	if p.openMapSetFn != nil {
		return p.openMapSetFn(pinDir)
	}
	tables, handles, err := serviceroutemap.OpenPinned(pinDir)
	if err != nil {
		return nil, nil, mapSetIDs{}, err
	}
	slots := mapSetSlots(tables)
	if len(slots) != len(handles) {
		for _, opened := range handles {
			_ = opened.Close()
		}
		return nil, nil, mapSetIDs{}, fmt.Errorf("service route map set has %d handles, want %d", len(handles), len(slots))
	}
	var ids mapSetIDs
	for index, handle := range handles {
		ids[slots[index]], err = kernelMapID(handle)
		if err != nil {
			for _, opened := range handles {
				_ = opened.Close()
			}
			return nil, nil, mapSetIDs{}, err
		}
	}
	return tables, handles, ids, nil
}

// mapSetSlots maps each OpenPinned handle to its serviceRouteMapNames slot.
// An absent optional map has no handle, so the handles after it would
// otherwise land in its slot and read as a map set change on every check.
func mapSetSlots(tables *serviceroutemap.Tables) []int {
	slots := make([]int, 0, len(serviceRouteMapNames))
	for index, name := range serviceRouteMapNames {
		switch name {
		case serviceroutemap.ServicePeerMapName:
			if !tables.PeersAvailable() {
				continue
			}
		case serviceroutemap.ServiceProducerSetMapName:
			if !tables.ProducerSetsAvailable() {
				continue
			}
		case serviceroutemap.ServiceRemoteTargetMapName:
			if !tables.RemoteTargetsAvailable() {
				continue
			}
		}
		slots = append(slots, index)
	}
	return slots
}

func (p *EBPFRouteProgrammer) readMapIDs(pinDir string) (mapSetIDs, error) {
	if p.readMapIDsFn != nil {
		return p.readMapIDsFn(pinDir)
	}
	var ids mapSetIDs
	for index, name := range serviceRouteMapNames {
		current, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, name), nil)
		if err != nil && optionalServiceRouteMap(name) && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return ids, fmt.Errorf("open current %s map: %w", name, err)
		}
		ids[index], err = kernelMapID(current)
		_ = current.Close()
		if err != nil {
			return ids, err
		}
	}
	return ids, nil
}

func kernelMapID(m *ebpf.Map) (ebpf.MapID, error) {
	info, err := m.Info()
	if err != nil {
		return 0, fmt.Errorf("read service route map info: %w", err)
	}
	id, ok := info.ID()
	if !ok {
		return 0, errors.New("kernel did not report service route map ID")
	}
	return id, nil
}

func (p *EBPFRouteProgrammer) closeHandles() {
	for _, handle := range p.mapHandles {
		_ = handle.Close()
	}
	p.mapHandles = nil
	p.tables = nil
	p.mapIDs = mapSetIDs{}
	p.mapIDsValid = false
	// An inherited gate belongs to the map set it was read from; ensureOpen
	// reads the next map set's gate.
	p.inheritedGate = false
}

// Missing links, and links with no attachment identity, withdraw their entries
// while preserving intent for recreation. Other lookup errors cannot prove that
// an interface has disappeared.
func (p *EBPFRouteProgrammer) recoverableEntries(intent RouteIntent) ([]appliedEntry, error) {
	entries, err := p.entries(intent)
	if intent.ConsumerEdgeAlias != "" {
		p.trackHeldEdgeGrant(intentKey(intent), errors.Is(err, errEdgeServiceUnguarded))
	}
	var missing netlink.LinkNotFoundError
	if errors.As(err, &missing) || errors.Is(err, errNoProducerInterface) ||
		errors.Is(err, serviceroutemap.ErrNoAttachmentIdentity) {
		return []appliedEntry{}, nil
	}
	if intent.ConsumerEdgeAlias != "" {
		// An unguarded edge link withdraws only its own grant, like a missing
		// link, so the node's other routes keep programming. Repair grants it
		// once the link runs a guarded classifier.
		if errors.Is(err, errEdgeServiceUnguarded) {
			p.noteUnguardedEdgeLink(intent.ConsumerDevice, err)
			return []appliedEntry{}, nil
		}
		if err == nil {
			delete(p.unguardedEdgeLinks, intent.ConsumerDevice)
		}
	}
	return entries, err
}

// errEdgeServiceUnguarded reports an edge link whose usid_service_egress
// program does not enforce the edge source and public listener checks.
var errEdgeServiceUnguarded = errors.New("edge link's service classifier does not enforce the edge checks")

// checkEdgeLink confirms that the link at ifindex is the edge attachment
// intent names, and that its service classifier refuses requests from a public
// listener link or through a closed edge gate. A classifier older than those
// checks would let the grant through without them.
func (p *EBPFRouteProgrammer) checkEdgeLink(ifindex uint32, intent RouteIntent) error {
	linkByIndex := p.edgeLinkFn
	if linkByIndex == nil {
		linkByIndex = netlink.LinkByIndex
	}
	link, err := linkByIndex(int(ifindex))
	if err != nil {
		return err
	}
	if link.Type() != "veth" || link.Attrs().Name != intent.ConsumerDevice ||
		link.Attrs().Alias != intent.ConsumerEdgeAlias {
		return fmt.Errorf("edge link %q does not belong to expected attachment", intent.ConsumerDevice)
	}
	guarded := p.serviceGuardedFn
	if guarded == nil {
		guarded = attach.ServiceEgressGuarded
	}
	// A guard that cannot be read is not a guard: withhold the grant, and
	// withdraw one already in place, rather than fail the repair and keep it.
	ok, err := guarded(p.pinDir(), intent.ConsumerDevice)
	if err != nil {
		return fmt.Errorf("%w: %q: read its service classifier: %w", errEdgeServiceUnguarded, intent.ConsumerDevice, err)
	}
	if !ok {
		return fmt.Errorf("%w: %q", errEdgeServiceUnguarded, intent.ConsumerDevice)
	}
	return nil
}

// trackHeldEdgeGrant marks or clears the held-grant mark of the edge intent at
// key.
func (p *EBPFRouteProgrammer) trackHeldEdgeGrant(key string, held bool) {
	if !held {
		delete(p.heldEdgeGrants, key)
		return
	}
	if p.heldEdgeGrants == nil {
		p.heldEdgeGrants = make(map[string]struct{})
	}
	p.heldEdgeGrants[key] = struct{}{}
}

// HeldEdgeGrants returns how many desired edge intents have their grant
// withheld because their link's service classifier does not enforce the edge
// checks. It drops marks of intents that are no longer desired, such as one
// removed or one whose Apply failed.
func (p *EBPFRouteProgrammer) HeldEdgeGrants() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	for key := range p.heldEdgeGrants {
		if len(p.desiredIntents[key]) == 0 {
			delete(p.heldEdgeGrants, key)
		}
	}
	return len(p.heldEdgeGrants)
}

func (p *EBPFRouteProgrammer) noteUnguardedEdgeLink(device string, err error) {
	if _, logged := p.unguardedEdgeLinks[device]; logged {
		return
	}
	if p.unguardedEdgeLinks == nil {
		p.unguardedEdgeLinks = make(map[string]struct{})
	}
	p.unguardedEdgeLinks[device] = struct{}{}
	slog.Warn("serviceroute: withholding a private service grant until the edge link is reattached", "err", err)
}

// errNoProducerInterface reports a LocalSet intent none of whose producers has
// an interface with an identity, so it withdraws like a missing interface.
var errNoProducerInterface = errors.New("no producer interface is ready")

func (p *EBPFRouteProgrammer) rebuildDesired() error {
	for _, key := range sortedIntentKeys(p.desiredIntents) {
		for _, intent := range p.desiredIntents[key] {
			entries, err := p.recoverableEntries(intent)
			if err != nil {
				return fmt.Errorf("re-derive service route state %s: %w", key, err)
			}
			applied, err := p.acquireSet(entries)
			if err != nil {
				return fmt.Errorf("rebuild service route state %s: %w", key, err)
			}
			p.appliedRefs[key] = append(p.appliedRefs[key], applied)
		}
	}
	return nil
}

func (p *EBPFRouteProgrammer) repairDesired() error {
	p.pruneProducerIncarnations()
	revoked, err := p.gateRevoked()
	if err != nil {
		return err
	}
	expired := p.expiredDesiredKeys(time.Now())
	needsRepair := p.generationIncomplete || len(expired) != 0 || revoked
	changed := make(map[string][][]appliedEntry)
	completeRefs := true
	for _, key := range sortedIntentKeys(p.desiredIntents) {
		if _, isExpired := expired[key]; isExpired {
			continue
		}
		intents := p.desiredIntents[key]
		sets := p.appliedRefs[key]
		if len(sets) != len(intents) {
			completeRefs = false
			needsRepair = true
		}
		freshSets := make([][]appliedEntry, 0, len(intents))
		for _, intent := range intents {
			fresh, err := p.recoverableEntries(intent)
			if err != nil {
				return fmt.Errorf("re-derive service route state %s: %w", key, err)
			}
			freshSets = append(freshSets, fresh)
		}
		if !reflect.DeepEqual(sets, freshSets) {
			changed[key] = freshSets
			needsRepair = true
		}
	}
	if !needsRepair {
		return nil
	}
	// Ordinary attachment churn must not close the node-wide forwarding gate.
	// Keep the full fail-closed rebuild for expiry, inconsistent state or errors.
	if !revoked && !p.generationIncomplete && len(expired) == 0 && completeRefs && p.syncFailures == 0 {
		if err := p.repairChangedEntries(changed); err != nil {
			p.generationWasFinalized = p.policyFinalized
			p.policyFinalized = false
			p.generationIncomplete = true
			p.markSyncFailure("__generation__")
			return errors.Join(err, p.closeGate())
		}
		return nil
	}
	// Value-bearing refs can share a kernel key. Transitioning them one intent
	// at a time lets a late release delete a value already rewritten with the
	// new interface token. Rebuild one complete generation behind the closed
	// gate instead.
	if err := p.closeGate(); err != nil {
		return err
	}
	if !p.generationIncomplete {
		p.generationWasFinalized = p.policyFinalized
	}
	p.policyFinalized = false
	p.generationIncomplete = true
	// Expired desired state is not an invalid replacement intent. It is stale
	// state to remove, including its access grants and reference counts. This
	// also lets the caller Remove it or Apply an explicit renewal afterwards.
	p.pruneDesiredKeys(expired)
	if err := p.tables.SweepPolicy(serviceroutemap.PolicySnapshot{}); err != nil {
		return fmt.Errorf("clear stale service policy generation: %w", err)
	}
	p.routeRefs = make(map[string]routeState)
	p.accessRefs = make(map[accessKey]accessState)
	p.denyRefs = make(map[denyKey]denyState)
	p.grantRefs = make(map[grantRef]int)
	p.setRefs = make(map[string]setState)
	p.appliedRefs = make(map[string][][]appliedEntry)
	p.pendingRollbacks = make(map[string][]appliedEntry)
	p.failedMutations = make(map[string]struct{})
	p.syncFailures = 0
	if err := p.rebuildDesired(); err != nil {
		p.markSyncFailure("__generation__")
		return err
	}
	if p.generationWasFinalized {
		if err := p.finalizeLocked(); err != nil {
			p.markSyncFailure("__generation__")
			return err
		}
	}
	p.generationIncomplete = false
	p.generationWasFinalized = false
	return nil
}

// gateRevoked reports whether a gate this process finalized open now reads
// closed. Every close of its own ends finalization first, so a closed gate
// under a finalized generation was closed by the datapath, as the CNI does
// before replacing an incompatible pinned map. The access, reverse and remote
// grant rows it drained are then rebuilt behind the gate before it reopens.
func (p *EBPFRouteProgrammer) gateRevoked() (bool, error) {
	if !p.policyFinalized {
		return false, nil
	}
	enabled, err := p.tables.PolicyEnabled()
	if err != nil {
		return false, err
	}
	return !enabled, nil
}

func (p *EBPFRouteProgrammer) expiredDesiredKeys(now time.Time) map[string]struct{} {
	expired := make(map[string]struct{})
	for key, intents := range p.desiredIntents {
		for _, intent := range intents {
			if !intent.AuthorizationValidUntil.IsZero() && !now.Before(intent.AuthorizationValidUntil) {
				expired[key] = struct{}{}
				break
			}
		}
	}
	return expired
}

func (p *EBPFRouteProgrammer) pruneDesiredKeys(keys map[string]struct{}) {
	for key := range keys {
		delete(p.desiredIntents, key)
	}
}

func (p *EBPFRouteProgrammer) markSyncFailure(key string) {
	if p.failedMutations == nil {
		p.failedMutations = make(map[string]struct{})
	}
	if _, exists := p.failedMutations[key]; exists {
		return
	}
	p.failedMutations[key] = struct{}{}
	p.syncFailures++
	// The previous generation was only trusted while this one rebuilt
	// cleanly. A failed mutation leaves the maps inconsistent, so fail closed
	// as a gate this process never opened would be. A failed close leaves
	// the gate inherited, and the next failure or Finalize retries it.
	if p.inheritedGate && p.tables != nil {
		_ = p.closeGate()
	}
}

func (p *EBPFRouteProgrammer) clearSyncFailure(key string) {
	if _, exists := p.failedMutations[key]; !exists {
		return
	}
	delete(p.failedMutations, key)
	if p.syncFailures > 0 {
		p.syncFailures--
	}
}

func (p *EBPFRouteProgrammer) acquireSet(entries []appliedEntry) ([]appliedEntry, error) {
	applied := make([]appliedEntry, 0, len(entries))
	for _, entry := range entries {
		if err := p.acquire(entry); err != nil {
			var rollbackErrs []error
			for index := len(applied) - 1; index >= 0; index-- {
				rollbackErrs = append(rollbackErrs, p.release(applied[index]))
			}
			return nil, errors.Join(err, errors.Join(rollbackErrs...))
		}
		applied = append(applied, entry)
	}
	return applied, nil
}

func sortedIntentKeys(intents map[string][]RouteIntent) []string {
	keys := make([]string, 0, len(intents))
	for key := range intents {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func (p *EBPFRouteProgrammer) retryRollback(key string) error {
	entries := p.pendingRollbacks[key]
	if len(entries) == 0 {
		return nil
	}
	remaining := make([]appliedEntry, 0, len(entries))
	var errs []error
	for _, entry := range entries {
		if err := p.release(entry); err != nil {
			remaining = append(remaining, entry)
			errs = append(errs, err)
		}
	}
	if len(remaining) == 0 {
		delete(p.pendingRollbacks, key)
	} else {
		p.pendingRollbacks[key] = remaining
	}
	return errors.Join(errs...)
}

func (p *EBPFRouteProgrammer) entries(intent RouteIntent) ([]appliedEntry, error) {
	if !intent.AuthorizationValidUntil.IsZero() && !time.Now().Before(intent.AuthorizationValidUntil) {
		return nil, errors.New("service route authorization expired")
	}
	serviceIP := intent.Service.IP
	frontendIP := serviceIP
	if intent.Frontend != nil {
		frontendIP = intent.Frontend.IP
	}
	entries := make([]appliedEntry, 0, 2*len(intent.Ports)+2)
	if intent.Kind == RouteIntentRemoteProducer {
		serviceIfindex, err := p.target(intent.ServiceDevice)
		if err != nil {
			return nil, fmt.Errorf("resolve service interface %q: %w", intent.ServiceDevice, err)
		}
		consumerSID, err := ipv6Bytes(intent.ConsumerSID)
		if err != nil {
			return nil, err
		}
		producerToken, err := p.tables.IdentityToken(serviceIfindex)
		if err != nil {
			return nil, err
		}
		if err := p.tables.SetPeer(serviceIfindex, producerToken, intent.ServiceNextHop); err != nil {
			return nil, err
		}
		// Producer-side source marker for fragments, whose missing transport
		// tuple cannot be matched against an individual grant.
		entries = append(entries, appliedEntry{access: &accessRef{
			ingressIfindex: serviceIfindex, address: serviceIP.String(), attachmentToken: producerToken,
			markerDirections: serviceroutemap.MarkerReply,
		}})
		entries = append(entries, appliedEntry{deny: &denyRef{
			ingressIfindex: serviceIfindex, address: serviceIP.String(), attachmentToken: producerToken,
			markerDirections: serviceroutemap.MarkerReply,
		}})
		for _, port := range intent.Ports {
			protocol, err := protocolNumber(port.Protocol)
			if err != nil {
				return nil, err
			}
			ref := grantRef{producerIfindex: serviceIfindex, address: serviceIP.String(),
				frontendAddress: frontendIP.String(), protocol: protocol,
				port: uint16(port.Port), grantID: intent.GrantID, consumerSID: consumerSID,
				producerToken: producerToken, authorizationValidUntil: authorizationUnixNano(intent.AuthorizationValidUntil)}
			entries = append(entries, appliedEntry{grant: &ref})
		}
		return entries, nil
	}
	consumerIfindex, err := p.target(intent.ConsumerDevice)
	if err != nil {
		return nil, fmt.Errorf("resolve consumer interface %q: %w", intent.ConsumerDevice, err)
	}
	consumerToken, err := p.tables.IdentityToken(consumerIfindex)
	if err != nil {
		return nil, err
	}
	if intent.ConsumerEdgeAlias != "" {
		if err := p.checkEdgeLink(consumerIfindex, intent); err != nil {
			return nil, err
		}
	}
	if err := p.tables.SetPeer(consumerIfindex, consumerToken, intent.ConsumerNextHop); err != nil {
		return nil, err
	}
	// A protocol/port-zero marker makes malformed or non-TCP/UDP traffic to a
	// configured service fail closed without conflating distinct real tuples.
	entries = append(entries, appliedEntry{access: &accessRef{
		ingressIfindex: consumerIfindex, address: frontendIP.String(), attachmentToken: consumerToken,
		markerDirections: serviceroutemap.MarkerRequest,
	}})
	entries = append(entries, appliedEntry{deny: &denyRef{
		ingressIfindex: consumerIfindex, address: frontendIP.String(), attachmentToken: consumerToken,
		markerDirections: serviceroutemap.MarkerRequest,
	}})
	var targetIfindex uint32
	var producerToken uint64
	var targetSID [16]byte
	var set *setRef
	switch intent.Kind {
	case RouteIntentLocalSet:
		var producerEntries []appliedEntry
		set, producerEntries, err = p.producerSet(intent)
		if err != nil {
			return nil, err
		}
		entries = append(entries, producerEntries...)
	case RouteIntentRemoteConsumer:
		targetSID, err = ipv6Bytes(intent.ServiceSID)
		if err != nil {
			return nil, err
		}
	default:
		targetIfindex, err = p.target(intent.ServiceDevice)
		if err != nil {
			return nil, fmt.Errorf("resolve service interface %q: %w", intent.ServiceDevice, err)
		}
		producerToken, err = p.tables.IdentityToken(targetIfindex)
		if err != nil {
			return nil, err
		}
		if err := p.tables.SetPeer(targetIfindex, producerToken, intent.ServiceNextHop); err != nil {
			return nil, err
		}
		// Local replies need the same address-only producer marker. Its
		// refcount is independent from the consumer marker because ifindex is
		// part of the key.
		entries = append(entries, appliedEntry{access: &accessRef{
			ingressIfindex: targetIfindex, address: serviceIP.String(), attachmentToken: producerToken,
			markerDirections: serviceroutemap.MarkerReply,
		}})
		entries = append(entries, appliedEntry{deny: &denyRef{
			ingressIfindex: targetIfindex, address: serviceIP.String(), attachmentToken: producerToken,
			markerDirections: serviceroutemap.MarkerReply,
		}})
	}
	for _, port := range intent.Ports {
		protocol, err := protocolNumber(port.Protocol)
		if err != nil {
			return nil, err
		}
		entries = append(entries, appliedEntry{access: &accessRef{
			ingressIfindex: consumerIfindex, address: frontendIP.String(), protocol: protocol, port: uint16(port.Port),
			attachmentToken: consumerToken,
		}})
		// The set goes in before the route that reads it, and so comes out
		// after it.
		if set != nil {
			portSet := *set
			portSet.ingressIfindex, portSet.address = consumerIfindex, frontendIP.String()
			portSet.protocol, portSet.port = protocol, uint16(port.Port)
			entries = append(entries, appliedEntry{set: &portSet})
		}
		ref := routeRef{ingressIfindex: consumerIfindex, address: frontendIP.String(),
			backendAddress: serviceIP.String(), mode: intent.Kind,
			protocol: protocol, port: uint16(port.Port), grantID: intent.GrantID,
			targetIfindex: targetIfindex, targetSID: targetSID, consumerToken: consumerToken,
			producerToken: producerToken, authorizationValidUntil: authorizationUnixNano(intent.AuthorizationValidUntil)}
		entries = append(entries, appliedEntry{route: &ref})
	}
	return entries, nil
}

// producerSet resolves a LocalSet intent's producers to their interfaces and
// identity tokens. It returns the set, without its route key, and each
// producer's reply markers.
//
// A producer whose interface does not exist, or has no identity yet, as while
// a replacement pod recreates it under the same name, is left out so the other
// producers keep serving. Only a set with no such producer left fails, with
// the lookup error.
// When the producers left are all draining, they all take new flows, because
// draining only prefers the producers that are gone.
//
// A producer whose interface was recreated after its node's health decision
// takes no new flow while another member does, until a decision made since
// arrives: the one it has is about the interface's predecessor.
func (p *EBPFRouteProgrammer) producerSet(intent RouteIntent) (*setRef, []appliedEntry, error) {
	if !p.tables.ProducerSetsAvailable() {
		return nil, nil, ErrProducerSetsUnavailable
	}
	if len(intent.Producers) == 0 || len(intent.Producers) > serviceroutemap.MaxProducers {
		return nil, nil, fmt.Errorf("service route producer set has %d members, want 1-%d",
			len(intent.Producers), serviceroutemap.MaxProducers)
	}
	serviceIP := intent.Service.IP.String()
	set := &setRef{}
	entries := make([]appliedEntry, 0, 2*len(intent.Producers))
	var missingErr error
	eligible := false
	var held [serviceroutemap.MaxProducers]bool
	for _, producer := range intent.Producers {
		ifindex, err := p.target(producer.Device)
		var missing netlink.LinkNotFoundError
		if errors.As(err, &missing) {
			missingErr = fmt.Errorf("resolve service interface %q: %w", producer.Device, err)
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("resolve service interface %q: %w", producer.Device, err)
		}
		token, err := p.tables.IdentityToken(ifindex)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			// The CNI creates the interface before it records its identity.
			missingErr = fmt.Errorf("resolve service interface %q identity: %w", producer.Device, err)
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if err := p.tables.SetPeer(ifindex, token, producer.NextHop); err != nil {
			return nil, nil, err
		}
		set.members[set.count] = serviceroutemap.ProducerMember{
			Ifindex: ifindex, Token: token, Eligible: !producer.Draining,
		}
		held[set.count] = !producer.Draining && p.awaitingHealth(producer, token)
		set.count++
		eligible = eligible || !producer.Draining
		entries = append(entries,
			appliedEntry{access: &accessRef{
				ingressIfindex: ifindex, address: serviceIP, attachmentToken: token,
				markerDirections: serviceroutemap.MarkerReply,
			}},
			appliedEntry{deny: &denyRef{
				ingressIfindex: ifindex, address: serviceIP, attachmentToken: token,
				markerDirections: serviceroutemap.MarkerReply,
			}},
		)
	}
	if set.count == 0 {
		return nil, nil, fmt.Errorf("%w: %w", errNoProducerInterface, missingErr)
	}
	if !eligible && missingErr != nil {
		for i := range set.count {
			set.members[i].Eligible = true
		}
	}
	// Holding every member would drop every new flow; hold none then.
	anyServing := false
	for i := range set.count {
		anyServing = anyServing || (set.members[i].Eligible && !held[i])
	}
	if anyServing {
		for i := range set.count {
			set.members[i].Eligible = set.members[i].Eligible && !held[i]
		}
	}
	return set, entries, nil
}

// awaitingHealth records token as producer's interface identity and reports
// whether producer's health decision was made while the interface's
// predecessor was still live. A producer with no decision is never held, nor
// one whose interface producerSet has seen with no other token.
func (p *EBPFRouteProgrammer) awaitingHealth(producer ProducerTarget, token uint64) bool {
	if p.producerIncarnations == nil {
		p.producerIncarnations = make(map[string]producerIncarnation)
	}
	now := p.now()
	current, seen := p.producerIncarnations[producer.Device]
	if seen && current.token != token {
		current.predecessorSeen = current.lastSeen
	}
	current.token, current.lastSeen = token, now
	p.producerIncarnations[producer.Device] = current
	// The predecessor was still live when last seen, so a decision made
	// before then is about it. Every decision about this interface is made
	// after the predecessor went away, so the hold always lifts with the
	// first one. Decisions are published to the second.
	return !current.predecessorSeen.IsZero() && !producer.HealthSince.IsZero() &&
		producer.HealthSince.Before(current.predecessorSeen.Truncate(time.Second))
}

// pruneProducerIncarnations forgets the interfaces no desired intent names as
// a producer.
func (p *EBPFRouteProgrammer) pruneProducerIncarnations() {
	if len(p.producerIncarnations) == 0 {
		return
	}
	wanted := make(map[string]bool, len(p.producerIncarnations))
	for _, intents := range p.desiredIntents {
		for _, intent := range intents {
			for _, producer := range intent.Producers {
				wanted[producer.Device] = true
			}
		}
	}
	for device := range p.producerIncarnations {
		if !wanted[device] {
			delete(p.producerIncarnations, device)
		}
	}
}

func (p *EBPFRouteProgrammer) now() time.Time {
	if p.nowFn != nil {
		return p.nowFn()
	}
	return time.Now()
}

func ipv6Bytes(ip net.IP) ([16]byte, error) {
	var out [16]byte
	if ip == nil || ip.To4() != nil || ip.To16() == nil {
		return out, fmt.Errorf("service route SID %q is not IPv6", ip)
	}
	copy(out[:], ip.To16())
	return out, nil
}

func (p *EBPFRouteProgrammer) target(name string) (uint32, error) {
	if p.targetIndexFn != nil {
		return p.targetIndexFn(name)
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		return 0, err
	}
	return uint32(link.Attrs().Index), nil
}

func (p *EBPFRouteProgrammer) acquire(entry appliedEntry) error {
	if entry.grant != nil {
		if p.grantRefs[*entry.grant] == 0 {
			g := entry.grant
			if err := p.tables.RegisterRemoteGrant(g.producerIfindex, net.ParseIP(g.address),
				net.ParseIP(g.frontendAddress), g.protocol, g.port, [16]byte(g.grantID), net.IP(g.consumerSID[:]),
				g.producerToken, authorizationTime(g.authorizationValidUntil)); err != nil {
				return err
			}
		}
		p.grantRefs[*entry.grant]++
		return nil
	}
	if entry.access != nil {
		key := accessRefKey(*entry.access)
		state := p.accessRefs[key]
		if accessStateCount(state) != 0 && state.token != entry.access.attachmentToken {
			return fmt.Errorf("service access %v has conflicting attachment tokens", key)
		}
		state.token = entry.access.attachmentToken
		incrementAccessState(&state, entry.access.markerDirections)
		if err := p.tables.RegisterAccess(key.ingressIfindex, net.ParseIP(key.address), key.protocol, key.port,
			state.token, accessStateDirections(state)); err != nil {
			return err
		}
		p.accessRefs[key] = state
		return nil
	}
	if entry.set != nil {
		key := setRefKey(*entry.set)
		state := p.setRefs[key]
		if len(state.refs) == 0 || state.refs[len(state.refs)-1] != *entry.set {
			if err := p.writeSet(*entry.set); err != nil {
				return err
			}
		}
		state.refs = append(state.refs, *entry.set)
		p.setRefs[key] = state
		return nil
	}
	if entry.deny != nil {
		key := denyRefKey(*entry.deny)
		state := p.denyRefs[key]
		if denyStateCount(state) != 0 && state.token != entry.deny.attachmentToken {
			return fmt.Errorf("service deny %v has conflicting attachment tokens", key)
		}
		state.token = entry.deny.attachmentToken
		incrementDenyState(&state, entry.deny.markerDirections)
		if err := p.tables.RegisterDeny(key.ingressIfindex, net.ParseIP(key.address), state.token,
			denyStateDirections(state)); err != nil {
			return err
		}
		p.denyRefs[key] = state
		return nil
	}

	key := routeRefKey(*entry.route)
	state, ok := p.routeRefs[key]
	if ok {
		if state.ref != *entry.route {
			return fmt.Errorf("service route %s has conflicting redirect targets", key)
		}
		state.count++
		p.routeRefs[key] = state
		return nil
	}
	var err error
	switch entry.route.mode {
	case RouteIntentLocalSet:
		err = p.tables.RegisterLocalSetRoute(entry.route.ingressIfindex, net.ParseIP(entry.route.address),
			net.ParseIP(entry.route.backendAddress), entry.route.protocol, entry.route.port,
			entry.route.consumerToken, authorizationTime(entry.route.authorizationValidUntil))
	case RouteIntentRemoteConsumer:
		err = p.tables.RegisterRemoteRoute(entry.route.ingressIfindex, net.ParseIP(entry.route.address),
			net.ParseIP(entry.route.backendAddress),
			[16]byte(entry.route.grantID), entry.route.protocol, entry.route.port, net.IP(entry.route.targetSID[:]),
			entry.route.consumerToken, authorizationTime(entry.route.authorizationValidUntil))
	default:
		err = p.tables.RegisterRoute(entry.route.ingressIfindex, net.ParseIP(entry.route.address),
			net.ParseIP(entry.route.backendAddress),
			entry.route.protocol, entry.route.port, entry.route.targetIfindex,
			entry.route.consumerToken, entry.route.producerToken, authorizationTime(entry.route.authorizationValidUntil))
	}
	if err != nil {
		return err
	}
	p.routeRefs[key] = routeState{count: 1, ref: *entry.route}
	return nil
}

func (p *EBPFRouteProgrammer) release(entry appliedEntry) error {
	if entry.set != nil {
		return p.releaseSet(*entry.set)
	}
	if entry.grant != nil {
		count := p.grantRefs[*entry.grant]
		if count > 1 {
			p.grantRefs[*entry.grant] = count - 1
			return nil
		}
		g := entry.grant
		if err := p.tables.UnregisterRemoteGrant(
			g.producerIfindex, net.ParseIP(g.address), g.protocol, g.port, [16]byte(g.grantID),
		); err != nil {
			return err
		}
		delete(p.grantRefs, *entry.grant)
		// The grant shares its remote target with the same grant on the
		// producer's other interface, while one replaces the other. Unregister
		// removed the target if it named this interface, so it goes back to the
		// other one.
		for other := range p.grantRefs {
			if other.producerIfindex != g.producerIfindex && other.address == g.address &&
				other.protocol == g.protocol && other.port == g.port && other.grantID == g.grantID {
				return p.tables.SetRemoteTarget(other.producerIfindex, net.ParseIP(other.address),
					other.protocol, other.port, [16]byte(other.grantID))
			}
		}
		return nil
	}
	if entry.access != nil {
		key := accessRefKey(*entry.access)
		state, ok := p.accessRefs[key]
		if !ok {
			return nil
		}
		decrementAccessState(&state, entry.access.markerDirections)
		if accessStateCount(state) == 0 {
			if err := p.tables.UnregisterAccess(
				key.ingressIfindex, net.ParseIP(key.address), key.protocol, key.port,
			); err != nil {
				return err
			}
			delete(p.accessRefs, key)
			return nil
		}
		if err := p.tables.RegisterAccess(key.ingressIfindex, net.ParseIP(key.address), key.protocol, key.port,
			state.token, accessStateDirections(state)); err != nil {
			return err
		}
		p.accessRefs[key] = state
		return nil
	}
	if entry.deny != nil {
		key := denyRefKey(*entry.deny)
		state, ok := p.denyRefs[key]
		if !ok {
			return nil
		}
		decrementDenyState(&state, entry.deny.markerDirections)
		if denyStateCount(state) == 0 {
			if err := p.tables.UnregisterDeny(key.ingressIfindex, net.ParseIP(key.address)); err != nil {
				return err
			}
			delete(p.denyRefs, key)
			return nil
		}
		if err := p.tables.RegisterDeny(key.ingressIfindex, net.ParseIP(key.address), state.token,
			denyStateDirections(state)); err != nil {
			return err
		}
		p.denyRefs[key] = state
		return nil
	}

	key := routeRefKey(*entry.route)
	state, ok := p.routeRefs[key]
	if !ok {
		return nil
	}
	if state.count > 1 {
		state.count--
		p.routeRefs[key] = state
		return nil
	}
	if err := p.tables.UnregisterRoute(entry.route.ingressIfindex, net.ParseIP(entry.route.address),
		entry.route.protocol, entry.route.port); err != nil {
		return err
	}
	delete(p.routeRefs, key)
	return nil
}

func (p *EBPFRouteProgrammer) releaseSet(ref setRef) error {
	key := setRefKey(ref)
	state, ok := p.setRefs[key]
	if !ok {
		return nil
	}
	index := -1
	for i := len(state.refs) - 1; i >= 0; i-- {
		if state.refs[i] == ref {
			index = i
			break
		}
	}
	if index < 0 {
		return nil
	}
	if len(state.refs) == 1 {
		if err := p.tables.UnregisterProducerSet(ref.ingressIfindex, net.ParseIP(ref.address),
			ref.protocol, ref.port); err != nil {
			return err
		}
		delete(p.setRefs, key)
		return nil
	}
	top := state.refs[len(state.refs)-1]
	remaining := append(append([]setRef(nil), state.refs[:index]...), state.refs[index+1:]...)
	if next := remaining[len(remaining)-1]; next != top {
		if err := p.writeSet(next); err != nil {
			return err
		}
	}
	p.setRefs[key] = setState{refs: remaining}
	return nil
}

func (p *EBPFRouteProgrammer) writeSet(ref setRef) error {
	return p.tables.RegisterProducerSet(ref.ingressIfindex, net.ParseIP(ref.address), ref.protocol, ref.port,
		ref.members[:ref.count])
}

func setRefKey(ref setRef) string {
	return fmt.Sprintf("%d|%s|%d|%d", ref.ingressIfindex, ref.address, ref.protocol, ref.port)
}

func protocolNumber(protocol api.NetworkServiceProtocol) (uint8, error) {
	switch protocol {
	case api.NetworkServiceProtocolTCP:
		return serviceroutemap.ProtocolTCP, nil
	case api.NetworkServiceProtocolUDP:
		return serviceroutemap.ProtocolUDP, nil
	default:
		return 0, fmt.Errorf("unsupported service route protocol %q", protocol)
	}
}

func accessRefKey(ref accessRef) accessKey {
	return accessKey{ingressIfindex: ref.ingressIfindex, address: ref.address, protocol: ref.protocol, port: ref.port}
}

func accessStateCount(state accessState) int { return state.regular + state.request + state.reply }

func accessStateDirections(state accessState) uint8 {
	var directions uint8
	if state.request != 0 {
		directions |= serviceroutemap.MarkerRequest
	}
	if state.reply != 0 {
		directions |= serviceroutemap.MarkerReply
	}
	return directions
}

func incrementAccessState(state *accessState, directions uint8) {
	if directions == 0 {
		state.regular++
	}
	if directions&serviceroutemap.MarkerRequest != 0 {
		state.request++
	}
	if directions&serviceroutemap.MarkerReply != 0 {
		state.reply++
	}
}

func decrementAccessState(state *accessState, directions uint8) {
	if directions == 0 && state.regular > 0 {
		state.regular--
	}
	if directions&serviceroutemap.MarkerRequest != 0 && state.request > 0 {
		state.request--
	}
	if directions&serviceroutemap.MarkerReply != 0 && state.reply > 0 {
		state.reply--
	}
}

func denyRefKey(ref denyRef) denyKey {
	return denyKey{ingressIfindex: ref.ingressIfindex, address: ref.address}
}

func denyStateCount(state denyState) int { return state.request + state.reply }

func denyStateDirections(state denyState) uint8 {
	var directions uint8
	if state.request != 0 {
		directions |= serviceroutemap.MarkerRequest
	}
	if state.reply != 0 {
		directions |= serviceroutemap.MarkerReply
	}
	return directions
}

func incrementDenyState(state *denyState, directions uint8) {
	if directions&serviceroutemap.MarkerRequest != 0 {
		state.request++
	}
	if directions&serviceroutemap.MarkerReply != 0 {
		state.reply++
	}
}

func decrementDenyState(state *denyState, directions uint8) {
	if directions&serviceroutemap.MarkerRequest != 0 && state.request > 0 {
		state.request--
	}
	if directions&serviceroutemap.MarkerReply != 0 && state.reply > 0 {
		state.reply--
	}
}

func routeRefKey(ref routeRef) string {
	return fmt.Sprintf("%d|%s|%d|%d", ref.ingressIfindex, ref.address, ref.protocol, ref.port)
}

func intentKey(intent RouteIntent) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "%s|%s|%s|%s|%s|%s|%s|%s|%s|%x",
		intent.Attachment, intent.ProducerAttachment, intent.Kind, intent.Service, intent.Frontend, intent.ConsumerDevice,
		intent.ServiceDevice, intent.ServiceSID, intent.ConsumerSID, intent.GrantID)
	fmt.Fprintf(&builder, "|peers:%s,%s", intent.ConsumerNextHop, intent.ServiceNextHop)
	if intent.ConsumerEdgeAlias != "" {
		fmt.Fprintf(&builder, "|edge:%s", intent.ConsumerEdgeAlias)
	}
	fmt.Fprintf(&builder, "|lease:%d", authorizationUnixNano(intent.AuthorizationValidUntil))
	for _, port := range intent.Ports {
		fmt.Fprintf(&builder, "|%s:%d", port.Protocol, port.Port)
	}
	for _, producer := range intent.Producers {
		fmt.Fprintf(&builder, "|producer:%s,%s,%s,%t,%d",
			producer.Attachment, producer.Device, producer.NextHop, producer.Draining,
			producer.HealthSince.UnixNano())
	}
	return builder.String()
}

func cloneRouteIntent(intent RouteIntent) RouteIntent {
	cloned := intent
	if intent.Service != nil {
		cloned.Service = &net.IPNet{
			IP:   append(net.IP(nil), intent.Service.IP...),
			Mask: append(net.IPMask(nil), intent.Service.Mask...),
		}
	}
	if intent.Frontend != nil {
		cloned.Frontend = &net.IPNet{IP: append(net.IP(nil), intent.Frontend.IP...),
			Mask: append(net.IPMask(nil), intent.Frontend.Mask...)}
	}
	cloned.ServiceSID = append(net.IP(nil), intent.ServiceSID...)
	cloned.ConsumerSID = append(net.IP(nil), intent.ConsumerSID...)
	cloned.ConsumerNextHop = append(net.IP(nil), intent.ConsumerNextHop...)
	cloned.ServiceNextHop = append(net.IP(nil), intent.ServiceNextHop...)
	cloned.Ports = append([]api.ServiceRouteProtocolPort(nil), intent.Ports...)
	if intent.Producers != nil {
		cloned.Producers = make([]ProducerTarget, len(intent.Producers))
		for i, producer := range intent.Producers {
			cloned.Producers[i] = producer
			cloned.Producers[i].NextHop = append(net.IP(nil), producer.NextHop...)
		}
	}
	return cloned
}

func (p *EBPFRouteProgrammer) pinDir() string {
	if p.PinDir != "" {
		return p.PinDir
	}
	return attach.PinDir
}

func authorizationUnixNano(until time.Time) int64 {
	if until.IsZero() {
		return 0
	}
	return until.UnixNano()
}

func authorizationTime(until int64) time.Time {
	if until == 0 {
		return time.Time{}
	}
	return time.Unix(0, until)
}
