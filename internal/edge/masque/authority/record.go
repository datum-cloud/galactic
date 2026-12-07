// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"

	"github.com/google/uuid"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/connectip"
)

const (
	// LabelGrant marks a Secret of the authority's namespace as a grant
	// record.
	LabelGrant = "masque.galactic.datumapis.com/grant"
	// LabelConnector names the connector of a grant record or of an
	// EdgeService the authority issued.
	LabelConnector = "masque.galactic.datumapis.com/connector"
	// recordKey is the Secret data key holding a record.
	recordKey = "grant.json"
	// MaxLifetime is the longest a credential may stay valid.
	MaxLifetime = 24 * time.Hour
	// MaxRoutes bounds a record's allowed destinations.
	MaxRoutes = 64
	// yes is the value of a set marker label or annotation.
	yes = "true"
)

// VPCRef identifies a VPC: its namespace and name, and the UID that pins
// the object.
type VPCRef struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
}

// Selector is the value a CONNECT-IP request names the VPC by:
// namespace/name.
func (v VPCRef) Selector() string { return v.Namespace + "/" + v.Name }

// Record is one connector's grant, as the operator approved it. A
// key-bound record instead holds an authorized Ed25519 public key and no
// credential digest or expiry; AuthorizedKeyController writes it from a
// MASQUEAuthorizedKey, and its Connector is KeyGrantID of the key, VPC,
// cell and endpoint.
type Record struct {
	EndpointHostname string                                    `json:"endpointHostname,omitempty"`
	EndpointRevision int64                                     `json:"endpointRevision,omitempty"`
	EndpointRef      *galacticv1alpha1.MASQUEEndpointReference `json:"endpointRef,omitempty"`
	// Connector is the connector's immutable UUID.
	Connector string `json:"connector"`
	// Cell is the only cell whose authority honors the record.
	Cell string `json:"cell"`
	// VPC is the only VPC the connector may use.
	VPC VPCRef `json:"vpc"`
	// Revision is the credential revision. Rotating or disabling the
	// credential increments it.
	Revision int64 `json:"revision"`
	// Digest is the hex SHA-256 digest of the current credential. A
	// key-bound record has none.
	Digest string `json:"digest,omitempty"`
	// PublicKey is the lowercase hex Ed25519 public key of a key-bound
	// record, which authenticates key tokens (see KeyTokenPrefix).
	PublicKey string `json:"publicKey,omitempty"`
	// Owner is the UID of the MASQUEAuthorizedKey a key-bound record was
	// written for.
	Owner string `json:"owner,omitempty"`
	// Expires is when the current credential stops being valid. A
	// key-bound record may have none.
	Expires time.Time `json:"expires,omitzero"`
	// Enabled is false once the operator revoked the connector.
	Enabled bool `json:"enabled"`
	// Assigned holds the ranges a key-bound record's writer assigned. With
	// it the record has no ledger entry.
	Assigned *Assignment `json:"assigned,omitempty"`
	// Routes are the gVPC destinations the connector may reach, advertised
	// to the client.
	Routes        []netip.Prefix                        `json:"routes,omitempty"`
	ResolverRoute *galacticv1alpha1.MASQUEResolverRoute `json:"resolverRoute,omitempty"`
	// TrafficPolicy is copied into every EdgeService the record yields.
	TrafficPolicy *galacticv1alpha1.TrafficPolicyBindingSpec `json:"trafficPolicy,omitempty"`
}

// Assignment is the /96 and attachment pool a MASQUEAuthorizedKey's writer
// assigned, in place of a ledger entry.
type Assignment struct {
	Prefix netip.Prefix `json:"prefix"`
	Pool   netip.Prefix `json:"pool"`
}

// validate reports the first malformed range of a.
func (a *Assignment) validate() error {
	p, pool := a.Prefix, a.Pool
	switch {
	case !p.IsValid() || !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() != 96 || p != p.Masked():
		return fmt.Errorf("assigned prefix %s is not a masked IPv6 /96", p)
	case !pool.IsValid() || !pool.Addr().Is6() || pool.Addr().Is4In6() || pool.Bits() < 64 || pool.Bits() > 120 ||
		pool != pool.Masked():
		return fmt.Errorf("assigned pool %s is not a masked IPv6 CIDR from /64 to /120", pool)
	case p.Overlaps(pool):
		return fmt.Errorf("assigned prefix %s overlaps assigned pool %s", p, pool)
	}
	return nil
}

// allocationSpace is the UUID namespace of an assignment's allocation ID.
var allocationSpace = uuid.MustParse("3a0f5d1c-8f0e-4a55-b0c0-6c1a6c3b7e12")

// entry is the allocation a's record has in place of a ledger entry. Its ID
// changes with either range, as a ledger entry's does when it is replaced.
func (a *Assignment) entry(connector string) Entry {
	id := uuid.NewSHA1(allocationSpace, []byte(a.Prefix.String()+"\x00"+a.Pool.String())).String()
	return Entry{Connector: connector, Allocation: id, Prefix: a.Prefix, Pool: a.Pool}
}

// RecordName is the name of connector's grant record Secret.
func RecordName(connector string) string { return "masque-grant-" + connector }

// validate reports the first malformed field of r.
func (r *Record) validate() error {
	if r.EndpointRef == nil && (r.EndpointRevision != 0 || r.EndpointHostname != "") {
		return errors.New("managed record is missing endpoint reference")
	}
	if r.EndpointRef != nil && (r.EndpointRevision <= 0 || r.EndpointRef.Namespace == "" ||
		r.EndpointRef.Name == "" || r.EndpointHostname == "") {
		return errors.New("named endpoint and accepted revision are required")
	}
	if _, err := uuid.Parse(r.Connector); err != nil || r.Connector != uuid.MustParse(r.Connector).String() {
		return fmt.Errorf("connector %q is not a lowercase UUID", r.Connector)
	}
	if r.Cell == "" || r.VPC.Namespace == "" || r.VPC.Name == "" || r.VPC.UID == "" {
		return errors.New("cell and VPC namespace, name and UID are required")
	}
	if r.PublicKey != "" {
		if r.Digest != "" || !validPublicKey(r.PublicKey) || r.Owner == "" || r.EndpointRef == nil {
			return errors.New("a key-bound record needs a lowercase hex Ed25519 public key, an owner, an endpoint " +
				"and no digest")
		}
	} else {
		if b, err := hex.DecodeString(r.Digest); err != nil || len(b) != 32 {
			return errors.New("digest is not a hex SHA-256 digest")
		}
		if r.Expires.IsZero() {
			return errors.New("a credential record needs an expiry")
		}
	}
	if r.Revision < 1 {
		return errors.New("a positive revision is required")
	}
	if len(r.Routes) > MaxRoutes {
		return fmt.Errorf("%d routes exceed the limit of %d", len(r.Routes), MaxRoutes)
	}
	for _, p := range r.Routes {
		if !p.IsValid() || !p.Addr().Is6() || p.Addr().Is4In6() || p != p.Masked() {
			return fmt.Errorf("route %s is not a masked IPv6 prefix", p)
		}
	}
	if _, err := connectip.ResolverHost(r.ResolverRoute, r.Routes); err != nil {
		return err
	}
	return r.validAssignment()
}

// validAssignment reports malformed assigned ranges, or ones on a record
// that is not key-bound.
func (r *Record) validAssignment() error {
	switch {
	case r.Assigned == nil:
		return nil
	case r.PublicKey == "":
		return errors.New("only a key-bound record has assigned ranges")
	}
	return r.Assigned.validate()
}

// decodeRecord reads the record of a grant Secret.
func decodeRecord(s *corev1.Secret) (*Record, error) {
	var r Record
	decoder := json.NewDecoder(bytes.NewReader(s.Data[recordKey]))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&r); err != nil {
		return nil, fmt.Errorf("decode grant record %s: %w", s.Name, err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("grant record %s has trailing content", s.Name)
	}
	if err := r.validate(); err != nil {
		return nil, fmt.Errorf("grant record %s: %w", s.Name, err)
	}
	if s.Name != RecordName(r.Connector) || s.Labels[LabelConnector] != r.Connector {
		return nil, fmt.Errorf("grant record %s is not named for connector %s", s.Name, r.Connector)
	}
	return &r, nil
}

// encodeRecord stores r in s.
func encodeRecord(s *corev1.Secret, r *Record) error {
	if err := r.validate(); err != nil {
		return err
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	s.Name = RecordName(r.Connector)
	if s.Labels == nil {
		s.Labels = map[string]string{}
	}
	s.Labels[LabelGrant] = yes
	s.Labels[LabelConnector] = r.Connector
	s.Type = corev1.SecretTypeOpaque
	s.Data = map[string][]byte{recordKey: b}
	return nil
}

// readRecord reads connector's record from namespace through reader. It
// returns the Secret too, for a conditional update.
func readRecord(ctx context.Context, reader client.Reader, namespace, connector string) (*Record, *corev1.Secret,
	error) {
	var s corev1.Secret
	if err := reader.Get(ctx, client.ObjectKey{Namespace: namespace, Name: RecordName(connector)}, &s); err != nil {
		return nil, nil, err
	}
	r, err := decodeRecord(&s)
	return r, &s, err
}
