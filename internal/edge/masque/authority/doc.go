// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package authority is the MASQUE grant authority: it authenticates
// connector credentials, keeps the durable connector allocation ledger and
// issues the finite EdgeService of each connector authorization, which the
// MASQUE provider's adapter consumes through masque.Authorizer.
//
// The operator keeps one grant record per connector in a Secret of the
// authority's namespace. A record stores the SHA-256 digest of the
// connector's bearer credential, never the credential, with its revision,
// expiry, enabled flag, VPC and allowed destinations. One ledger ConfigMap
// per VPC and cell holds every connector's /96 and attachment pool; retired
// entries stay as tombstones, so no /96 or pool is ever reassigned, and
// count toward the ledger's MaxEntries.
//
// AuthorizedKeyController turns each enabled MASQUEAuthorizedKey of the
// namespace into a key-bound record: an Ed25519 public key authorized on
// one MASQUEEndpoint for one VPC, with no credential digest and no expiry.
// Its identity is the key, endpoint and VPC, so a key has one /96 and at
// most one forwarding session on each endpoint, and may be authorized on
// every endpoint of a VPC at once. Disabling or deleting the resource
// deletes the record but keeps the /96 for the same key, endpoint and VPC.
// Another resource for the same key, endpoint and VPC takes the record
// over, under a new revision, only once the owner stops authorizing it. A
// resource may carry the /96 and attachment pool its writer assigned; the
// record then holds them and has no ledger entry, and the controller
// refuses ranges that overlap another key's or a ledger's. The controller
// checks that the named VPC exists and that the key's assigned ranges lie
// inside the VPC's networks, and refuses a key with a route that neither
// lies inside those networks nor is a private DNS resolver address the
// operator configures, so a writer cannot widen a key past its VPC. Where the
// operator configures the platform's network pool, a route may also be the
// whole prefix of the VPC's network, which spans the other locations.
// Which VPC a writer may name rests on who is bound to write the resource
// and on the authority's tenant binding in the VPC's namespace, without
// which it cannot read the VPC and grants nothing. A client presents a
// short-lived key token signed with that key (see KeyTokenPrefix); the
// authority verifies it with the record's key and checks its audience
// against the host the request was sent to, which the provider passes on,
// and the endpoint's hostname. The token only opens an authorization:
// Refresh never looks at it again, so the authorization lasts while the
// record exists at the same revision.
//
// Authorize matches a credential against every record in constant time,
// rereads the record, the VPC and the ledger without a cache, and issues one
// EdgeService per authorization incarnation, bound to the calling provider
// pod. Its validUntil is the credential expiry, if the record has one, or
// the read start plus TTL less IssuerSkew, whichever is earlier. Refresh
// repeats those reads and renews validUntil only while the credential
// revision is current and enabled. Retire, revocation and rotation set validUntil in the past and
// mark the incarnation retired, which is never renewed again. The authority
// rereads the API objects before issuing anything, so a restarted instance
// needs nothing from the last one. Its record of used key tokens is in
// memory.
//
// Server serves Authorize, Refresh and Retire over HTTPS to provider pods
// that present a pod-bound ServiceAccount token, and Client is the provider
// side's masque.Authorizer.
package authority
