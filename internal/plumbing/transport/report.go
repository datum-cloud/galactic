// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"errors"
	"log/slog"
	"slices"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	"go.miloapis.com/instrumentation/labels"
	"go.miloapis.com/instrumentation/metrics"
)

// Metric label names. Reason uses the shared constant so a failure's log line
// and its counter join.
const (
	labelSide      = "side"
	labelInterface = "interface"
	labelMode      = "mode"
	labelVLANID    = "vlan_id"
	labelParent    = "parent"
)

// sideInfo is 1 for every side the process currently resolves, labelled with
// its derived state. A side that changes or goes away loses its old series.
var sideInfo = metrics.NewGaugeVec(prometheus.GaugeOpts{
	Name: "galactic_transport_side_info",
	Help: "Derived transport state of each selected side: mode, VLAN ID and parent, always 1.",
}, []string{labelSide, labelInterface, labelMode, labelVLANID, labelParent})

// validationFailures counts resolutions refused by a transport contract rule.
var validationFailures = metrics.NewCounterVec(prometheus.CounterOpts{
	Name: "galactic_transport_validation_failures_total",
	Help: "Side resolutions refused by a transport contract rule, by side and rule.",
}, []string{labelSide, labels.Reason})

// sideChanges counts changes in a side's derived state between resolutions.
var sideChanges = metrics.NewCounterVec(prometheus.CounterOpts{
	Name: "galactic_transport_side_changes_total",
	Help: "Changes in a side's derived transport state between resolutions, by side and kind of change.",
}, []string{labelSide, labels.Reason})

// ChangeKind is what moved on a side between two resolutions. Its value is the
// reason label on galactic_transport_side_changes_total.
type ChangeKind string

const (
	ChangeAdded   ChangeKind = "added"
	ChangeRemoved ChangeKind = "removed"
	// ChangeRecreated: the same name now has another ifindex, so the
	// netdevice was deleted and created again. Anything keyed by the old
	// ifindex is stale.
	ChangeRecreated ChangeKind = "recreated"
	ChangeMode      ChangeKind = "mode_changed"
	ChangeVLANID    ChangeKind = "vlan_id_changed"
	ChangeParent    ChangeKind = "parent_changed"
	ChangeMembers   ChangeKind = "members_changed"
)

// Change is one difference between two resolutions of a side's interface.
type Change struct {
	Kind ChangeKind
	// Old is the zero Resolution for ChangeAdded; New is for ChangeRemoved.
	Old, New Resolution
}

// Diff returns the changes from prev to next, matching sides by side and
// logical interface name. A nil Set is empty.
func Diff(prev, next *Set) []Change {
	type key struct {
		side Side
		name string
	}
	old := make(map[key]Resolution)
	for _, r := range prev.Sides() {
		old[key{r.Side, r.Interface}] = r
	}
	var out []Change
	for _, n := range next.Sides() {
		k := key{n.Side, n.Interface}
		o, ok := old[k]
		delete(old, k)
		if !ok {
			out = append(out, Change{Kind: ChangeAdded, New: n})
			continue
		}
		for _, kind := range changed(o, n) {
			out = append(out, Change{Kind: kind, Old: o, New: n})
		}
	}
	for _, o := range prev.Sides() {
		if _, gone := old[key{o.Side, o.Interface}]; gone {
			out = append(out, Change{Kind: ChangeRemoved, Old: o})
		}
	}
	return out
}

func changed(o, n Resolution) []ChangeKind {
	var out []ChangeKind
	if o.Index != n.Index {
		out = append(out, ChangeRecreated)
	}
	if o.Mode != n.Mode {
		out = append(out, ChangeMode)
	}
	if o.VLANID != n.VLANID {
		out = append(out, ChangeVLANID)
	}
	if o.ParentIndex != n.ParentIndex || o.Parent != n.Parent {
		out = append(out, ChangeParent)
	}
	if !slices.Equal(o.Members, n.Members) {
		out = append(out, ChangeMembers)
	}
	return out
}

// Tracker publishes one component's resolved sides as logs and metrics, and
// reports what changed between successive resolutions. One process holds one
// Tracker; its methods are safe to call from any goroutine.
type Tracker struct {
	component string

	mu      sync.Mutex
	current *Set
	seen    bool

	// failMu guards the failure Record last reported.
	failMu      sync.Mutex
	lastFailure string
	invalid     *ValidationError
}

// NewTracker returns a Tracker whose log lines name component, such as
// "galactic-cni".
func NewTracker(component string) *Tracker {
	return &Tracker{component: component}
}

// Observe records next as the component's current sides. The first call logs
// every side; later calls log and count each change since the previous call.
// Either way the side info series are replaced, so a side that is gone or
// moved loses its old series. It returns the changes, which a caller uses to
// clean up state keyed by an old ifindex or parent.
func (t *Tracker) Observe(next *Set) []Change {
	t.mu.Lock()
	defer t.mu.Unlock()

	changes := Diff(t.current, next)
	for _, r := range t.current.Sides() {
		sideInfo.DeleteLabelValues(infoLabels(r)...)
	}
	for _, r := range next.Sides() {
		sideInfo.WithLabelValues(infoLabels(r)...).Set(1)
	}

	if !t.seen {
		for _, r := range next.Sides() {
			slog.Info("transport: resolved side", "component", t.component, "transport", r)
		}
	} else {
		for _, c := range changes {
			r := c.New
			if c.Kind == ChangeRemoved {
				r = c.Old
			}
			sideChanges.WithLabelValues(string(r.Side), string(c.Kind)).Inc()
			slog.Info("transport: side changed", "component", t.component, labels.Reason, string(c.Kind),
				"previous", c.Old, "transport", c.New)
		}
	}
	t.current, t.seen = next, true
	return changes
}

// Current returns the Set last passed to Observe, nil before the first.
func (t *Tracker) Current() *Set {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.current
}

// Fail records a failed resolution. A *ValidationError is counted by its side
// and rule; any error is logged. The previously observed sides stay current,
// since that is what the component still has attached.
func (t *Tracker) Fail(err error) {
	if err == nil {
		return
	}
	var ve *ValidationError
	if errors.As(err, &ve) {
		validationFailures.WithLabelValues(string(ve.Side), string(ve.Rule)).Inc()
		slog.Error("transport: side failed validation", "component", t.component,
			labelSide, string(ve.Side), labelInterface, ve.Interface, labels.Reason, string(ve.Rule),
			"err", err)
		return
	}
	slog.Warn("transport: could not resolve sides", "component", t.component, "err", err)
}

// Record publishes one resolution of the component's sides: set, which may be
// partial or nil, and err, the resolution's failure or nil.
//
// A failure is logged and counted once while it persists (Fail), so a check
// that runs on every netlink event does not repeat it, and
// galactic_transport_validation_failures_total counts distinct failures. A
// nil err clears it. A non-nil set is then observed (Observe).
//
// It returns the *ValidationError err carries, nil when it carries none, and
// whether that differs from the previous call's. A component treats a
// non-nil result as a broken contract: at startup it refuses to start, later
// it reports not-ready until a resolution succeeds.
func (t *Tracker) Record(set *Set, err error) (invalid *ValidationError, changed bool) {
	t.failMu.Lock()
	var ve *ValidationError
	if !errors.As(err, &ve) {
		ve = nil
	}
	changed = !sameValidation(t.invalid, ve)
	t.invalid = ve
	report := false
	switch {
	case err == nil:
		t.lastFailure = ""
	case err.Error() != t.lastFailure:
		t.lastFailure = err.Error()
		report = true
	}
	t.failMu.Unlock()

	if report {
		t.Fail(err)
	}
	if set != nil {
		t.Observe(set)
	}
	return ve, changed
}

// Invalid returns the *ValidationError the last Record call carried, nil
// when it carried none or Record was never called.
func (t *Tracker) Invalid() *ValidationError {
	t.failMu.Lock()
	defer t.failMu.Unlock()
	return t.invalid
}

func sameValidation(a, b *ValidationError) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func infoLabels(r Resolution) []string {
	return []string{string(r.Side), r.Interface, string(r.Mode), r.vlanLabel(), r.Parent}
}
