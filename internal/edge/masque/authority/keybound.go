// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

// KeyBoundRequest describes a new key-bound connector: one that
// authenticates with tokens signed by its Ed25519 key, so no credential is
// generated, stored or returned.
type KeyBoundRequest struct {
	EndpointRef *galacticv1alpha1.MASQUEEndpointReference
	// VPC is the VPC's namespace and name; its UID is read from the API.
	VPC VPCRef
	// Connector is the connector's UUID; empty means a new random one.
	Connector string
	// PublicKey is the connector's Ed25519 public key, lowercase hex.
	PublicKey string
	// Lifetime bounds the grant; zero means it never expires and lasts
	// until it is disabled or deleted.
	Lifetime      time.Duration
	Routes        []netip.Prefix
	TrafficPolicy *galacticv1alpha1.TrafficPolicyBindingSpec
}

// KeyBoundUpdate changes a key-bound grant. Nil fields are kept.
type KeyBoundUpdate struct {
	// Routes replaces the allowed destinations. A forwarding session ends
	// at its next refresh and the connector reconnects with the new ones.
	Routes *[]netip.Prefix
	// Enabled disables or reenables the grant under the next revision. A
	// disabled grant admits nothing and ends its session at the next
	// refresh.
	Enabled *bool
	// Lifetime sets the expiry to now plus Lifetime; zero removes it.
	Lifetime *time.Duration
}

// KeyBound is a key-bound grant as its record holds it, with the /96 its
// connector is allocated.
type KeyBound struct {
	Connector string         `json:"connector"`
	PublicKey string         `json:"publicKey"`
	Revision  int64          `json:"revision"`
	VPC       string         `json:"vpc"`
	Prefix    netip.Prefix   `json:"prefix"`
	Expires   time.Time      `json:"expires,omitzero"`
	Enabled   bool           `json:"enabled"`
	Routes    []netip.Prefix `json:"routes,omitempty"`
}

// keyBoundExpiry returns now plus lifetime, or no expiry for zero.
func (g Grants) keyBoundExpiry(lifetime time.Duration) (time.Time, error) {
	switch {
	case lifetime < 0:
		return time.Time{}, fmt.Errorf("lifetime %v is negative", lifetime)
	case lifetime == 0:
		return time.Time{}, nil
	}
	return g.Now().Add(lifetime).UTC().Truncate(time.Second), nil
}

// CreateKeyBound allocates the connector's /96 in the ledger of its VPC and
// cell and writes its key-bound grant record. It refuses a connector that
// already has a record, and a key another record of this cell already holds
// for the VPC, so a token names exactly one connector. Creation is
// otherwise as Create, including how to recover from a failed record write.
func (g Grants) CreateKeyBound(ctx context.Context, req KeyBoundRequest) (KeyBound, error) {
	if !validPublicKey(req.PublicKey) {
		return KeyBound{}, errors.New("public key is not lowercase hex of an Ed25519 public key")
	}
	expires, err := g.keyBoundExpiry(req.Lifetime)
	if err != nil {
		return KeyBound{}, err
	}
	r, err := g.newRecord(ctx, req.EndpointRef, req.VPC, req.Connector)
	if err != nil {
		return KeyBound{}, err
	}
	r.PublicKey, r.Expires, r.Routes, r.TrafficPolicy = req.PublicKey, expires, req.Routes, req.TrafficPolicy
	if err := g.keyFree(ctx, r); err != nil {
		return KeyBound{}, err
	}
	e, err := g.store(ctx, r, "update or delete it instead")
	if err != nil {
		return KeyBound{}, err
	}
	return keyBound(r, e.Prefix), nil
}

// KeyBound reads the connector's key-bound grant and its /96.
func (g Grants) KeyBound(ctx context.Context, connector string) (KeyBound, error) {
	r, _, err := readRecord(ctx, g.Client, g.Namespace, connector)
	if err != nil {
		return KeyBound{}, fmt.Errorf("read grant record of %s: %w", connector, err)
	}
	if r.Cell != g.Cell || g.Cell == "" {
		return KeyBound{}, errors.New("grant belongs to another cell")
	}
	if r.PublicKey == "" {
		return KeyBound{}, fmt.Errorf("connector %s's grant is not key-bound", connector)
	}
	return g.withPrefix(ctx, r)
}

// UpdateKeyBound applies update to the connector's key-bound grant and
// returns the result.
func (g Grants) UpdateKeyBound(ctx context.Context, connector string, update KeyBoundUpdate) (KeyBound, error) {
	var out *Record
	err := g.update(ctx, connector, func(r *Record) error {
		if r.PublicKey == "" {
			return errors.New("grant is not key-bound")
		}
		if update.Routes != nil {
			r.Routes = slices.Clone(*update.Routes)
		}
		if update.Lifetime != nil {
			expires, err := g.keyBoundExpiry(*update.Lifetime)
			if err != nil {
				return err
			}
			r.Expires = expires
		}
		if update.Enabled != nil && *update.Enabled != r.Enabled {
			if *update.Enabled {
				if err := g.keyFree(ctx, r); err != nil {
					return err
				}
			}
			r.Enabled = *update.Enabled
			r.Revision++
		}
		out = r
		return nil
	})
	if err != nil {
		return KeyBound{}, err
	}
	return g.withPrefix(ctx, out)
}

// Delete revokes the connector, tombstones its allocation as Retire does,
// and deletes its grant record. Deleting a connector with neither record
// nor allocation succeeds.
func (g Grants) Delete(ctx context.Context, connector string) error {
	if err := g.Retire(ctx, connector); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return err
	}
	_, s, err := readRecord(ctx, g.Client, g.Namespace, connector)
	switch {
	case apierrors.IsNotFound(err):
		return nil
	case err != nil:
		return fmt.Errorf("read grant record of %s: %w", connector, err)
	}
	err = g.Client.Delete(ctx, s, client.Preconditions{UID: &s.UID, ResourceVersion: &s.ResourceVersion})
	if err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("delete grant record of %s: %w", connector, err)
	}
	return nil
}

// keyFree refuses r's key when another record of r's cell holds it for r's
// VPC.
func (g Grants) keyFree(ctx context.Context, r *Record) error {
	var list corev1.SecretList
	if err := g.Client.List(ctx, &list, client.InNamespace(g.Namespace),
		client.MatchingLabels{LabelGrant: yes}); err != nil {
		return fmt.Errorf("list grant records: %w", err)
	}
	for i := range list.Items {
		other, err := decodeRecord(&list.Items[i])
		if err != nil || other.Connector == r.Connector {
			continue
		}
		if other.PublicKey == r.PublicKey && other.Cell == r.Cell && other.VPC.Selector() == r.VPC.Selector() {
			return fmt.Errorf("connector %s already holds key %s for VPC %s", other.Connector, r.PublicKey,
				r.VPC.Selector())
		}
	}
	return nil
}

// withPrefix returns r as a KeyBound with its connector's /96, which is
// left invalid when the ledger holds none.
func (g Grants) withPrefix(ctx context.Context, r *Record) (KeyBound, error) {
	l, _, err := g.ledgers().Read(ctx, r.VPC.UID, r.Cell)
	if err != nil {
		return KeyBound{}, err
	}
	e, _ := l.Lookup(r.Connector)
	return keyBound(r, e.Prefix), nil
}

func keyBound(r *Record, prefix netip.Prefix) KeyBound {
	return KeyBound{Connector: r.Connector, PublicKey: r.PublicKey, Revision: r.Revision, VPC: r.VPC.Selector(),
		Prefix: prefix, Expires: r.Expires, Enabled: r.Enabled, Routes: r.Routes}
}
