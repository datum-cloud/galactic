// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package installer

import (
	"errors"
	"testing"

	"go.datum.net/galactic/internal/plumbing/transport"
)

func stubTransport(t *testing.T, selected []string, selErr error,
	resolve func(transport.Side, []string) ([]transport.Resolution, error),
) {
	t.Helper()
	origSel, origRes, origTracker := selectedInterfacesFn, resolveTransportFn, cniTransport
	t.Cleanup(func() {
		selectedInterfacesFn, resolveTransportFn, cniTransport = origSel, origRes, origTracker
	})
	selectedInterfacesFn = func() ([]string, error) { return selected, selErr }
	resolveTransportFn = resolve
	cniTransport = transport.NewTracker("test")
	clearTransportFailure()
	t.Cleanup(clearTransportFailure)
}

func TestCheckTransport(t *testing.T) {
	valid := func(side transport.Side, names []string) ([]transport.Resolution, error) {
		return []transport.Resolution{{
			Side: side, Interface: names[0], Index: 7, Mode: transport.ModeTagged,
			VLANID: 101, Parent: "bond0", ParentIndex: 3, Members: []string{"m0"},
		}}, nil
	}

	t.Run("valid selection is observed", func(t *testing.T) {
		stubTransport(t, []string{"bond0.101"}, nil, valid)
		if err := checkTransport(); err != nil {
			t.Fatal(err)
		}
		if lower, vid, ok := cniTransport.Current().VLANLower(7); !ok || lower != 3 || vid != 101 {
			t.Fatalf("VLANLower = %d, %d, %v", lower, vid, ok)
		}
	})

	t.Run("validation failure is returned", func(t *testing.T) {
		stubTransport(t, []string{"bond0.0"}, nil,
			func(side transport.Side, names []string) ([]transport.Resolution, error) {
				return nil, &transport.ValidationError{Side: side, Interface: names[0], Rule: transport.RuleVLANID}
			})
		var ve *transport.ValidationError
		if err := checkTransport(); !errors.As(err, &ve) {
			t.Fatalf("err = %v, want a *transport.ValidationError", err)
		}
	})

	t.Run("a persisting failure is reported once and cleared by success", func(t *testing.T) {
		calls := 0
		stubTransport(t, []string{"bond0.0"}, nil,
			func(side transport.Side, names []string) ([]transport.Resolution, error) {
				calls++
				if calls > 2 {
					return valid(side, names)
				}
				return nil, &transport.ValidationError{Side: side, Interface: names[0], Rule: transport.RuleVLANID}
			})
		_ = checkTransport()
		first := lastTransportFailure
		_ = checkTransport()
		if first == "" || lastTransportFailure != first {
			t.Fatalf("last failure = %q then %q, want one recorded failure", first, lastTransportFailure)
		}
		if err := checkTransport(); err != nil || lastTransportFailure != "" {
			t.Fatalf("after success: err %v, last failure %q", err, lastTransportFailure)
		}
	})

	t.Run("transient failures are not fatal", func(t *testing.T) {
		stubTransport(t, nil, errors.New("no default route yet"), valid)
		if err := checkTransport(); err != nil {
			t.Fatalf("selection failure: %v", err)
		}
		stubTransport(t, []string{"bond0.101"}, nil,
			func(transport.Side, []string) ([]transport.Resolution, error) {
				return nil, errors.New("netlink dump interrupted")
			})
		if err := checkTransport(); err != nil {
			t.Fatalf("netlink failure: %v", err)
		}
	})
}
