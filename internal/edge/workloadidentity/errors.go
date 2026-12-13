// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadidentity

import "net/http"

// RefusalError says why a credential was refused. Its reason is a fixed
// string and never holds token content, so it is safe to log and to return.
type RefusalError struct {
	// Status is the HTTP status to answer with: 401 for a bad credential,
	// 403 when no rule grants it anything, and 503 when it can't be admitted
	// now: no decision can be made, or its token ID is held by a live
	// session.
	Status int
	// Reason is a fixed, machine-readable reason.
	Reason string
}

// Error returns the fixed reason.
func (e RefusalError) Error() string {
	return "workload identity refused: " + e.Reason
}

func unauthorized(reason string) RefusalError {
	return RefusalError{Status: http.StatusUnauthorized, Reason: reason}
}

func unavailable(reason string) RefusalError {
	return RefusalError{Status: http.StatusServiceUnavailable, Reason: reason}
}

// The refusals. Each is comparable with errors.Is.
var (
	errMalformed           = unauthorized("malformed")
	errUnknownIssuer       = unauthorized("unknown_issuer")
	errUnknownKey          = unauthorized("unknown_key")
	errBadSignature        = unauthorized("bad_signature")
	errWrongAudience       = unauthorized("wrong_audience")
	errExpired             = unauthorized("expired")
	errNotYetValid         = unauthorized("not_yet_valid")
	errLifetimeTooLong     = unauthorized("lifetime_too_long")
	errMissingClaim        = unauthorized("missing_claim")
	errClaimMismatch       = unauthorized("claim_mismatch")
	errProofRequired       = unauthorized("proof_required")
	errProofInvalid        = unauthorized("proof_invalid")
	errNoDeviceCredentials = unauthorized("device_credentials_not_allowed")
	errWrongType           = unauthorized("wrong_type")
	errNoMatchingRule      = RefusalError{Status: http.StatusForbidden, Reason: "no_matching_rule"}
	errReused              = unavailable("reused")
	errNoConfiguration     = unavailable("no_configuration")
	errStaleConfiguration  = unavailable("stale_configuration")
	errTooManySpentIDs     = unavailable("too_many_spent_token_ids")
)
