// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package ownership

import (
	"slices"
	"testing"
)

func recorded(t *testing.T, a *Authority) bool {
	t.Helper()
	scopes, err := a.Scopes()
	if err != nil {
		t.Fatal(err)
	}
	return slices.Contains(scopes, scope)
}

// TestForgetDeletesAcceptedRecord removes a record the caller accepts, and a
// later writer claims the scope as a new one.
func TestForgetDeletesAcceptedRecord(t *testing.T) {
	a, _ := owned(t)
	forgot, err := a.Forget(scope, ownedBy("cni"))
	if err != nil || !forgot {
		t.Fatalf("forget = %t, %v; want true, nil", forgot, err)
	}
	if recorded(t, a) {
		t.Fatal("record still listed after forget")
	}
	tk, err := a.Claim(scope, "cni")
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := newAuthority(t).Claim(scope, "cni")
	if err != nil {
		t.Fatal(err)
	}
	if !tk.Resync || tk.Generation != fresh.Generation || tk.Revision != fresh.Revision {
		t.Fatalf("claim after forget = %+v, want what a new scope gives: %+v", tk, fresh)
	}
}

// TestForgetKeepsRefusedRecord leaves a record the caller does not accept.
func TestForgetKeepsRefusedRecord(t *testing.T) {
	a, _ := owned(t)
	forgot, err := a.Forget(scope, ownedBy("other"))
	if err != nil || forgot {
		t.Fatalf("forget = %t, %v; want false, nil", forgot, err)
	}
	if !recorded(t, a) {
		t.Fatal("record deleted though the caller refused it")
	}
}

// TestForgetKeepsOpenTransferAndIsIdempotent leaves a record whose transfer is
// open, and treats a missing record as forgotten.
func TestForgetKeepsOpenTransferAndIsIdempotent(t *testing.T) {
	a, _ := owned(t)
	if _, err := a.Fence(scope); err != nil {
		t.Fatal(err)
	}
	any := func(Record) bool { return true }
	if forgot, err := a.Forget(scope, any); err != nil || forgot {
		t.Fatalf("forget during a transfer = %t, %v; want false, nil", forgot, err)
	}
	if !recorded(t, a) {
		t.Fatal("record deleted during a transfer")
	}

	b := newAuthority(t)
	if forgot, err := b.Forget(scope, any); err != nil || !forgot {
		t.Fatalf("forget of a missing record = %t, %v; want true, nil", forgot, err)
	}
}
