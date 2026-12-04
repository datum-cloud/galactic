// Package masquegrant exposes the cell-scoped grant ledger to trusted brokers.
// Callers must provision a ledger explicitly; minting never initializes one.
//
// A grant is either a credential grant (Create, Rotate), whose opaque
// credential is returned once, or a key-bound grant (CreateKeyBound,
// UpdateKeyBound), which holds the connector's Ed25519 public key and no
// secret: the connector presents a dck1 token signed with that key, as the
// authority package documents. Disable, Retire and Delete apply to both.
//
// The caller's client must read without a cache. It needs get, list,
// create, update and delete on Secrets (grant records) and get, list,
// create and update on ConfigMaps (ledgers and endpoint fences) in the
// authority namespace, and get on VPCs in the tenant namespace. Grants that
// name an endpoint also need get and list on MASQUEEndpoints in the
// authority namespace, and Ledgers.Init needs list on EdgeServices in the
// tenant namespace.
package masquegrant

import (
	"context"
	"net/netip"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/masque/authority"
)

type EndpointRef = galacticv1alpha1.MASQUEEndpointReference

type VPCRef struct {
	Namespace string
	Name      string
}

func (ref VPCRef) Selector() string { return ref.Namespace + "/" + ref.Name }

type CreateRequest struct {
	EndpointRef   *EndpointRef
	VPC           VPCRef
	Connector     string
	Lifetime      time.Duration
	Routes        []netip.Prefix
	TrafficPolicy *galacticv1alpha1.TrafficPolicyBindingSpec
}

type Issued = authority.Issued

// KeyBoundRequest describes a new key-bound connector. PublicKey is the
// lowercase hex Ed25519 public key; Lifetime zero means no expiry.
type KeyBoundRequest struct {
	EndpointRef   *EndpointRef
	VPC           VPCRef
	Connector     string
	PublicKey     string
	Lifetime      time.Duration
	Routes        []netip.Prefix
	TrafficPolicy *galacticv1alpha1.TrafficPolicyBindingSpec
}

// KeyBound is a key-bound grant with the /96 its connector is allocated.
type KeyBound = authority.KeyBound

// KeyBoundUpdate changes a key-bound grant; nil fields are kept.
type KeyBoundUpdate = authority.KeyBoundUpdate

type Grants struct{ grants authority.Grants }

type Ledgers struct{ ledgers authority.Ledgers }

func New(cellClient client.Client, namespace, cell string) Grants {
	return Grants{grants: authority.Grants{Client: cellClient, Namespace: namespace, Cell: cell, Now: time.Now}}
}

func NewLedgers(cellClient client.Client, namespace string) Ledgers {
	return Ledgers{ledgers: authority.Ledgers{Client: cellClient, Namespace: namespace, Now: time.Now}}
}

func (grants Grants) Create(ctx context.Context, request CreateRequest) (Issued, error) {
	return grants.grants.Create(ctx, authority.CreateRequest{EndpointRef: request.EndpointRef,
		VPC:       authority.VPCRef{Namespace: request.VPC.Namespace, Name: request.VPC.Name},
		Connector: request.Connector, Lifetime: request.Lifetime,
		Routes: request.Routes, TrafficPolicy: request.TrafficPolicy})
}

func (grants Grants) Rotate(ctx context.Context, connector string, lifetime time.Duration) (Issued, error) {
	return grants.grants.Rotate(ctx, connector, lifetime)
}

func (grants Grants) Disable(ctx context.Context, connector string) error {
	return grants.grants.Disable(ctx, connector)
}

func (grants Grants) Retire(ctx context.Context, connector string) error {
	return grants.grants.Retire(ctx, connector)
}

func (ledgers Ledgers) Init(ctx context.Context, vpc VPCRef, cell string, connectors, pools netip.Prefix) error {
	return ledgers.ledgers.Init(ctx, authority.VPCRef{Namespace: vpc.Namespace, Name: vpc.Name}, cell, connectors, pools)
}

// CreateKeyBound allocates the connector's /96 and writes its key-bound
// grant. No secret is generated; the result carries the /96.
func (grants Grants) CreateKeyBound(ctx context.Context, request KeyBoundRequest) (KeyBound, error) {
	return grants.grants.CreateKeyBound(ctx, authority.KeyBoundRequest{EndpointRef: request.EndpointRef,
		VPC:       authority.VPCRef{Namespace: request.VPC.Namespace, Name: request.VPC.Name},
		Connector: request.Connector, PublicKey: request.PublicKey, Lifetime: request.Lifetime,
		Routes: request.Routes, TrafficPolicy: request.TrafficPolicy})
}

// KeyBound reads the connector's key-bound grant and its /96.
func (grants Grants) KeyBound(ctx context.Context, connector string) (KeyBound, error) {
	return grants.grants.KeyBound(ctx, connector)
}

// UpdateKeyBound changes the connector's routes, enabled flag or expiry.
func (grants Grants) UpdateKeyBound(ctx context.Context, connector string, update KeyBoundUpdate) (KeyBound, error) {
	return grants.grants.UpdateKeyBound(ctx, connector, update)
}

// Delete revokes the connector, tombstones its /96 and deletes its grant.
// Its UUID cannot be granted again.
func (grants Grants) Delete(ctx context.Context, connector string) error {
	return grants.grants.Delete(ctx, connector)
}
