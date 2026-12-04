// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/google/uuid"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/masque/endpoints"
)

// Grants provisions connector grant records in Namespace for an operator.
// Client must read without a cache.
type Grants struct {
	Client    client.Client
	Namespace string
	Cell      string
	Now       func() time.Time
}

// Issued is a credential as issued to an operator: the only time the
// credential itself is returned.
type Issued struct {
	Connector  string       `json:"connector"`
	Credential string       `json:"credential"`
	Revision   int64        `json:"revision"`
	VPC        string       `json:"vpc"`
	Prefix     netip.Prefix `json:"prefix"`
	Expires    time.Time    `json:"expires"`
}

// CreateRequest describes a new connector.
type CreateRequest struct {
	EndpointRef *galacticv1alpha1.MASQUEEndpointReference
	// VPC is the VPC's namespace and name; its UID is read from the API.
	VPC VPCRef
	// Connector is the connector's UUID; empty means a new random one.
	Connector string
	// Lifetime is how long the credential is valid, at most MaxLifetime.
	Lifetime      time.Duration
	Routes        []netip.Prefix
	TrafficPolicy *galacticv1alpha1.TrafficPolicyBindingSpec
}

func (g Grants) ledgers() Ledgers {
	return Ledgers{Client: g.Client, Namespace: g.Namespace, Now: g.Now}
}

// expiry returns now plus lifetime, refusing a lifetime outside
// (0, MaxLifetime].
func (g Grants) expiry(lifetime time.Duration) (time.Time, error) {
	if lifetime <= 0 || lifetime > MaxLifetime {
		return time.Time{}, fmt.Errorf("lifetime %v is not within (0, %v]", lifetime, MaxLifetime)
	}
	return g.Now().Add(lifetime).UTC().Truncate(time.Second), nil
}

// Create allocates the connector's /96 in the ledger of its VPC and cell,
// writes its grant record with a new credential and returns that
// credential. It refuses a connector that already has a record.
//
// The allocation is written before the record. When the record write
// fails, the error names the connector: creating it again with the same
// Connector reuses its allocation rather than taking another /96, and
// Retire tombstones it.
func (g Grants) Create(ctx context.Context, req CreateRequest) (Issued, error) {
	expires, err := g.expiry(req.Lifetime)
	if err != nil {
		return Issued{}, err
	}
	cred := NewCredential()
	r, err := g.newRecord(ctx, req.EndpointRef, req.VPC, req.Connector)
	if err != nil {
		return Issued{}, err
	}
	r.Digest, r.Expires, r.Routes, r.TrafficPolicy = Digest(cred), expires, req.Routes, req.TrafficPolicy
	e, err := g.store(ctx, r, "rotate it for a new credential")
	if err != nil {
		return Issued{}, err
	}
	return Issued{Connector: r.Connector, Credential: cred, Revision: r.Revision, VPC: r.VPC.Selector(),
		Prefix: e.Prefix, Expires: expires}, nil
}

// newRecord returns the enabled first revision of connector's record, for
// the VPC that ref names now and the endpoint endpointRef names, if any,
// without its credential. An empty connector is a new random UUID.
func (g Grants) newRecord(ctx context.Context, endpointRef *galacticv1alpha1.MASQUEEndpointReference, ref VPCRef,
	connector string) (*Record, error) {
	if g.Cell == "" {
		return nil, errors.New("configured cell is required")
	}
	if connector == "" {
		connector = uuid.NewString()
	}
	var vpc cloudv1alpha1.VPC
	if err := g.Client.Get(ctx, client.ObjectKey{Namespace: ref.Namespace, Name: ref.Name}, &vpc); err != nil {
		return nil, fmt.Errorf("read VPC %s: %w", ref.Selector(), err)
	}
	if ref.UID != "" && ref.UID != string(vpc.UID) {
		return nil, fmt.Errorf("VPC %s has UID %s, not %s", ref.Selector(), vpc.UID, ref.UID)
	}
	ref.UID = string(vpc.UID)
	r := &Record{EndpointRef: endpointRef, Connector: connector, Cell: g.Cell, VPC: ref, Revision: 1, Enabled: true}
	if endpointRef != nil {
		if !vpc.DeletionTimestamp.IsZero() {
			return nil, errors.New("endpoint grant VPC is being deleted")
		}
		endpoint, err := endpoints.Resolve(ctx, g.Client, g.Namespace, "", endpointRef)
		if err != nil {
			return nil, err
		}
		r.EndpointHostname = endpoint.Spec.Hostname
		r.EndpointRevision, _, err = endpoints.GrantRevision(ctx, g.Client, g.Namespace, r.EndpointHostname)
		if err != nil {
			return nil, err
		}
	}
	return r, nil
}

// store allocates r's connector its /96 and writes r. exists is the advice
// given when the connector already has a record.
func (g Grants) store(ctx context.Context, r *Record, exists string) (Entry, error) {
	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: g.Namespace}}
	if err := encodeRecord(s, r); err != nil {
		return Entry{}, err
	}
	e, err := g.ledgers().Allocate(ctx, r.VPC.UID, r.Cell, r.Connector)
	if err != nil {
		return Entry{}, fmt.Errorf("allocate connector %s: %w", r.Connector, err)
	}
	if err := g.Client.Create(ctx, s); err != nil {
		if apierrors.IsAlreadyExists(err) {
			return Entry{}, fmt.Errorf("connector %s already has a grant record; %s: %w", r.Connector, exists, err)
		}
		return Entry{}, fmt.Errorf("create grant record of connector %s, which holds %s; create it again with "+
			"this connector to keep that /96, or retire it: %w", r.Connector, e.Prefix, err)
	}
	return e, nil
}

// Rotate replaces the connector's credential with a new one valid for
// lifetime, under the next revision, and returns it. Authorizations issued
// under the old revision are no longer renewed, and the old credential
// admits nothing.
func (g Grants) Rotate(ctx context.Context, connector string, lifetime time.Duration) (Issued, error) {
	expires, err := g.expiry(lifetime)
	if err != nil {
		return Issued{}, err
	}
	cred := NewCredential()
	var out Issued
	var vpcUID, cell string
	err = g.update(ctx, connector, func(r *Record) error {
		if r.PublicKey != "" {
			return errors.New("a key-bound grant has no credential to rotate")
		}
		if !r.Enabled {
			return errors.New("connector is disabled")
		}
		if r.EndpointRef != nil {
			var vpc cloudv1alpha1.VPC
			key := client.ObjectKey{Namespace: r.VPC.Namespace, Name: r.VPC.Name}
			if err := g.Client.Get(ctx, key, &vpc); err != nil {
				return err
			}
			if string(vpc.UID) != r.VPC.UID || !vpc.DeletionTimestamp.IsZero() {
				return errors.New("endpoint grant VPC was replaced or is being deleted")
			}
			endpoint, err := endpoints.Resolve(ctx, g.Client, g.Namespace, "", r.EndpointRef)
			if err != nil {
				return err
			}
			if endpoint.Spec.Hostname != r.EndpointHostname {
				return errors.New("endpoint identity changed")
			}
			revision, revoked, err := endpoints.GrantRevision(ctx, g.Client, g.Namespace, r.EndpointHostname)
			if err != nil {
				return err
			}
			if r.EndpointRevision <= revoked {
				return errors.New("endpoint grant revoked")
			}
			r.EndpointRevision = revision
		}
		r.Revision++
		r.Digest, r.Expires = Digest(cred), expires
		out = Issued{Connector: r.Connector, Credential: cred, Revision: r.Revision, VPC: r.VPC.Selector(),
			Expires: expires}
		vpcUID, cell = r.VPC.UID, r.Cell
		return nil
	})
	if err != nil {
		return Issued{}, err
	}
	// The new credential is committed: return it even when the prefix,
	// which is informational, cannot be read.
	if l, _, err := g.ledgers().Read(ctx, vpcUID, cell); err == nil {
		if e, ok := l.Lookup(connector); ok {
			out.Prefix = e.Prefix
		}
	}
	return out, nil
}

// Disable revokes the connector under the next revision: its credential
// admits nothing and its authorizations are no longer renewed.
func (g Grants) Disable(ctx context.Context, connector string) error {
	return g.update(ctx, connector, func(r *Record) error {
		if r.Enabled {
			r.Enabled = false
			r.Revision++
		}
		return nil
	})
}

// Retire disables the connector and tombstones its allocation, so its /96
// and attachment pool are never allocated again. A connector whose record
// was never written, because Create failed after allocating, has its
// allocation tombstoned in whichever of the authority's ledgers holds it.
func (g Grants) Retire(ctx context.Context, connector string) error {
	if err := g.Disable(ctx, connector); apierrors.IsNotFound(err) {
		return g.retireUnrecorded(ctx, connector, err)
	} else if err != nil {
		return err
	}
	r, _, err := readRecord(ctx, g.Client, g.Namespace, connector)
	if err != nil {
		return err
	}
	if r.Cell != g.Cell {
		return errors.New("grant belongs to another cell")
	}
	return g.ledgers().Retire(ctx, r.VPC.UID, r.Cell, connector)
}

// retireUnrecorded tombstones the allocations of connector, which has no
// record. notFound is the error reading the record returned, for a
// connector no ledger holds either.
func (g Grants) retireUnrecorded(ctx context.Context, connector string, notFound error) error {
	held, err := g.ledgers().holding(ctx, connector)
	if err != nil {
		return err
	}
	if len(held) == 0 {
		return notFound
	}
	found := false
	for _, l := range held {
		if l.Cell != g.Cell {
			continue
		}
		found = true
		if err := g.ledgers().Retire(ctx, l.VPC.UID, l.Cell, connector); err != nil {
			return err
		}
	}
	if !found {
		return notFound
	}
	// A Create that wrote the record since Disable found none leaves it
	// enabled; disable it as Retire does a recorded connector.
	if err := g.Disable(ctx, connector); err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	return nil
}

// update applies change to a fresh read of the connector's record and
// writes it back conditioned on the read's UID and resourceVersion.
func (g Grants) update(ctx context.Context, connector string, change func(*Record) error) error {
	if g.Cell == "" {
		return errors.New("configured cell is required")
	}
	r, s, err := readRecord(ctx, g.Client, g.Namespace, connector)
	if err != nil {
		return fmt.Errorf("read grant record of %s: %w", connector, err)
	}
	if r.Cell != g.Cell {
		return errors.New("grant belongs to another cell")
	}
	if err := change(r); err != nil {
		return fmt.Errorf("connector %s: %w", connector, err)
	}
	if err := encodeRecord(s, r); err != nil {
		return err
	}
	if err := g.Client.Update(ctx, s); err != nil {
		return fmt.Errorf("update grant record of %s: %w", connector, err)
	}
	return nil
}
