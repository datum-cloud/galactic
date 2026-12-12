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
	origSel, origPub, origRes, origTracker := selectedInterfacesFn, publicInterfaceFn, resolveSidesFn, cniTransport
	t.Cleanup(func() {
		selectedInterfacesFn, publicInterfaceFn, resolveSidesFn, cniTransport = origSel, origPub, origRes, origTracker
	})
	selectedInterfacesFn = func() ([]string, error) { return selected, selErr }
	publicInterfaceFn = func() (string, error) { return "", nil }
	resolveSidesFn = func(names []string, _ string) (*transport.Set, error) {
		rs, err := resolve(transport.SideUnassigned, names)
		if err != nil {
			return nil, err
		}
		return transport.NewSet(rs...)
	}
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

	t.Run("the public side is passed through and a rejection is returned", func(t *testing.T) {
		stubTransport(t, []string{"fab1", "pub1.101"}, nil, valid)
		var gotPublic string
		publicInterfaceFn = func() (string, error) { return "pub2", nil }
		resolveSidesFn = func(names []string, public string) (*transport.Set, error) {
			gotPublic = public
			return nil, &transport.ValidationError{
				Side: transport.SidePublic, Interface: public, Rule: transport.RulePublicNotSelected,
			}
		}
		var ve *transport.ValidationError
		if err := checkTransport(); !errors.As(err, &ve) || ve.Rule != transport.RulePublicNotSelected {
			t.Fatalf("err = %v, want %s", err, transport.RulePublicNotSelected)
		}
		if gotPublic != "pub2" {
			t.Fatalf("resolved with public %q, want pub2", gotPublic)
		}
	})

	t.Run("a malformed public setting is fatal", func(t *testing.T) {
		stubTransport(t, []string{"bond1"}, nil, valid)
		publicInterfaceFn = func() (string, error) { return "", errors.New("names no interface") }
		if err := checkTransport(); err == nil {
			t.Fatal("checkTransport succeeded with a malformed public setting")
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
