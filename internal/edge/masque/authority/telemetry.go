// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"errors"

	"github.com/prometheus/client_golang/prometheus"
	"go.miloapis.com/instrumentation/labels"
	"go.miloapis.com/instrumentation/metrics"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"go.datum.net/galactic/internal/edge/connectip"
)

// Calls, the call label of decisionsTotal. The label is not named endpoint,
// which the collection pipeline reserves for the scrape target's port.
const (
	labelCall = "call"

	callAuthorize = "authorize"
	callRefresh   = "refresh"
	callRetire    = "retire"
)

// Decision outcomes, the outcome label of decisionsTotal. Every
// ErrUnavailable case has its own outcome, so an operator can tell why the
// provider saw authorizer_failed without the authority's logs.
const (
	outcomeOK              = "ok"
	outcomeUnauthenticated = "unauthenticated"
	outcomeForbidden       = "forbidden"
	outcomeInvalid         = "invalid"
	// outcomePendingRelease is a connector whose previous authorization core
	// has not released yet.
	outcomePendingRelease        = "pending_release"
	outcomeTokenInUse            = "token_in_use"
	outcomeGrantRecordListFailed = "grant_record_list_failed"
	outcomeGrantRecordReadFailed = "grant_record_read_failed"
	outcomeVPCReadFailed         = "vpc_read_failed"
	// outcomeVPCNoFabricID is a VPC galactic-controller has not given a
	// fabric identifier yet.
	outcomeVPCNoFabricID     = "vpc_no_fabric_id"
	outcomeLedgerReadFailed  = "ledger_read_failed"
	outcomeServiceReadFailed = "service_read_failed"
	// outcomeServiceInvalid is an issued EdgeService without a validUntil.
	outcomeServiceInvalid    = "service_invalid"
	outcomeTokenReviewFailed = "token_review_failed"
	outcomeWriteFailed       = "write_failed"
	outcomeUnavailableOther  = "unavailable_other"
)

// retireReason is why an authorization was retired, the reason label of
// retirementsTotal.
type retireReason string

const (
	// retireSuperseded is a new Authorize call of the same connector.
	retireSuperseded retireReason = "superseded"
	// retireExpired is a Refresh of an authorization past its validUntil.
	retireExpired retireReason = "expired"
	// retireRefused is a Refresh the authority refused.
	retireRefused retireReason = "refused"
	// retireRangesInUse is an authorization issued while another service of
	// the VPC still carried its ranges.
	retireRangesInUse retireReason = "ranges_in_use"
	// retireGrantChanged is a grant record that changed while an
	// authorization was issued or renewed.
	retireGrantChanged retireReason = "grant_changed"
	// retireProvider is the provider's Retire call.
	retireProvider retireReason = "provider"
	// The sweep's reasons.
	retireGrantRecordDeleted     retireReason = "grant_record_deleted"
	retireGrantDisabledOrExpired retireReason = "grant_disabled_or_expired"
	retireCredentialRotated      retireReason = "credential_rotated"
	retireNotRenewed             retireReason = "not_renewed"
)

// labelCell is the cell label of the ledger metrics: the authority's
// --cell, or the cell an allocation names.
const labelCell = "cell"

// Ledger allocation refusals, the reason label of ledgerRefusalsTotal. Each
// is a refusal that stays until an operator acts on the ledger or RBAC; a
// passing API error is not counted.
const (
	// refusalFull is a ledger at MaxEntries, retired entries included.
	refusalFull = "full"
	// refusalTooLarge is a ledger whose next entry would encode over
	// maxLedgerBytes.
	refusalTooLarge = "too_large"
	// refusalRetired is a connector whose entry is retired.
	refusalRetired = "retired"
	// refusalMissing is a VPC with no ledger in the cell.
	refusalMissing = "missing"
	// refusalMalformed is a ledger that does not decode, or names another
	// VPC or cell than its ConfigMap's name.
	refusalMalformed = "malformed"
	// refusalForbidden is a ledger read or write the API server forbids.
	refusalForbidden = "forbidden"
)

// Every label is an enum or a cell, never a connector, pod, VPC or service,
// so the series count does not grow with the connectors or VPCs served.
// Those identities go to the authority's log lines and the key's status.
var (
	decisionsTotal = metrics.NewCounterVec(prometheus.CounterOpts{
		Name: "galactic_masque_authority_decisions_total",
		Help: "MASQUE grant authority calls, by call (authorize, refresh, retire) and outcome.",
	}, []string{labelCall, labels.Outcome})
	retirementsTotal = metrics.NewCounterVec(prometheus.CounterOpts{
		Name: "galactic_masque_authority_retirements_total",
		Help: "Authorizations the MASQUE grant authority retired, by reason.",
	}, []string{labels.Reason})
	ledgerRefusalsTotal = metrics.NewCounterVec(prometheus.CounterOpts{
		Name: "galactic_masque_authority_ledger_refusals_total",
		Help: "Connector allocations the MASQUE grant authority's ledgers refused, by cell and reason.",
	}, []string{labelCell, labels.Reason})
	ledgerFillRatio = metrics.NewGaugeVec(prometheus.GaugeOpts{
		Name: "galactic_masque_authority_ledger_fill_ratio",
		Help: "Entries of the cell's fullest allocation ledger, retired ones included, as a share of the limit.",
	}, []string{labelCell})
)

// refusalReason is the reason label of an Allocate call that returned err,
// or "" when err is nil or passing.
func refusalReason(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrLedgerMissing):
		return refusalMissing
	case apierrors.IsForbidden(err):
		return refusalForbidden
	}
	if r, ok := errors.AsType[allocationRefusalError](err); ok {
		return r.reason
	}
	return ""
}

// unavailableError tags an error wrapping ErrUnavailable with its outcome.
// Its text and the errors it wraps are err's.
type unavailableError struct {
	outcome string
	err     error
}

func (e *unavailableError) Error() string { return e.err.Error() }
func (e *unavailableError) Unwrap() error { return e.err }

// unavailable tags err, which wraps ErrUnavailable, with outcome.
func unavailable(outcome string, err error) error {
	return &unavailableError{outcome: outcome, err: err}
}

// outcome is the outcome label of a call that returned err. It checks the
// errors in the order status does, so the label agrees with the HTTP status.
func outcome(err error) string {
	switch {
	case err == nil:
		return outcomeOK
	case errors.Is(err, connectip.ErrUnauthenticated):
		return outcomeUnauthenticated
	case errors.Is(err, connectip.ErrForbidden):
		return outcomeForbidden
	case errors.Is(err, ErrInvalid):
		return outcomeInvalid
	}
	if u, ok := errors.AsType[*unavailableError](err); ok {
		return u.outcome
	}
	return outcomeUnavailableOther
}
