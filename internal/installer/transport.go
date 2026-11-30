// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"go.datum.net/galactic/internal/plumbing/ebpf/attach"
	"go.datum.net/galactic/internal/plumbing/transport"
)

// cniTransport publishes the transport state of the interfaces galactic-cni
// is pointed at. galactic-cni's list can name both sides (the public side only
// for same-node gateway delivery), so each is reported as SideUnassigned.
var cniTransport = transport.NewTracker("galactic-cni")

// Override points so tests can drive checkTransport without host netlink.
var (
	selectedInterfacesFn = attach.SelectedInterfaces
	resolveTransportFn   = transport.ResolveAll
)

// applyNodeInterfaces applies this node's GALACTIC_CNI_EBPF_INTERFACES_BY_NODE
// entry before anything resolves the interface list. node may be empty, in
// which case the node name comes from the environment.
func applyNodeInterfaces(node string) error {
	names, err := attach.ApplyNodeOverride(node)
	if err != nil {
		return fmt.Errorf("per-node eBPF interface selection: %w", err)
	}
	if names != nil {
		slog.Info("Using this node's own eBPF interface list", "interfaces", names)
	}
	return nil
}

// checkTransport resolves the selected interfaces through the transport
// contract and publishes the result: derived mode, VLAN ID, parent and members
// in the log and galactic_transport_side_info, and each change since the last
// check in galactic_transport_side_changes_total.
//
// It returns a *transport.ValidationError, such as a VLAN with ID 0, an
// 802.1ad VLAN, a stacked VLAN or a named interface that does not exist, so the
// caller can refuse to start. Any other failure, such as auto-detection finding
// no route yet, is logged and returns nil: ResolveInterfaces reports it on its
// own path, and the next check retries.
func checkTransport() error {
	names, err := selectedInterfacesFn()
	if err != nil {
		reportTransportFailure(err)
		return nil
	}
	rs, err := resolveTransportFn(transport.SideUnassigned, names)
	if err == nil {
		var set *transport.Set
		if set, err = transport.NewSet(rs...); err == nil {
			clearTransportFailure()
			cniTransport.Observe(set)
			return nil
		}
	}
	reportTransportFailure(err)
	var ve *transport.ValidationError
	if errors.As(err, &ve) {
		return err
	}
	return nil
}

// lastTransportFailure is the failure checkTransport last reported, so a
// failure that persists across checks is logged and counted once, and
// galactic_transport_validation_failures_total counts distinct failures
// rather than health-check ticks. A success clears it.
var (
	transportFailureMu   sync.Mutex
	lastTransportFailure string
)

func reportTransportFailure(err error) {
	transportFailureMu.Lock()
	defer transportFailureMu.Unlock()
	if err.Error() == lastTransportFailure {
		return
	}
	lastTransportFailure = err.Error()
	cniTransport.Fail(err)
}

func clearTransportFailure() {
	transportFailureMu.Lock()
	defer transportFailureMu.Unlock()
	lastTransportFailure = ""
}

// recheckTransport re-runs checkTransport after startup. A validation failure
// then is reported, not fatal: the datapath keeps the hooks it has, and
// checkTransport has already logged and counted it.
func recheckTransport() {
	_ = checkTransport()
}

// onAttachedSetChange is the watcher's OnChange callback: it keeps the
// conflist in step with the attached set and re-checks the transport sides.
func onAttachedSetChange(names []string) {
	rewriteEBPFInterfaces(names)
	recheckTransport()
}
