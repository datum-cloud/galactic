// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package connectip

import (
	"errors"
	"net/http"
	"strings"
	"time"
)

// ProxyName identifies the proxy in the Proxy-Status header (RFC 9209) of
// every refusal.
const ProxyName = "galactic-connectip"

// Proxy-Status error types (RFC 9209, section 2.3) the server sends.
const (
	// ProxyErrorRequest is a request that is not valid CONNECT-IP for this
	// server.
	ProxyErrorRequest = "http_request_error"
	// ProxyErrorDenied is a request refused for its credential.
	ProxyErrorDenied = "http_request_denied"
	// ProxyErrorLimit is a request over a session or admission cap.
	ProxyErrorLimit = "connection_limit_reached"
	// ProxyErrorUnavailable is a request the proxy cannot serve now, as
	// while its packet path is being prepared.
	ProxyErrorUnavailable = "destination_unavailable"
	// ProxyErrorInternal is any other refusal the proxy answers itself.
	ProxyErrorInternal = "proxy_internal_response"
	// ProxyErrorPathMTU is an HTTP/3 request refused because its path
	// cannot carry a MinInnerMTU packet. RFC 9209 registers no type for
	// it, so this one is Galactic's own. It is the only refusal that tells a
	// client another transport may succeed where HTTP/3 cannot.
	ProxyErrorPathMTU = "galactic_path_mtu"
)

// retrySoon is the Retry-After of a refusal the server expects to clear on
// its own within moments: a full server, a closing one, or an admission that
// ended before its tunnel opened.
const retrySoon = time.Second

// CauseError is an Admit error that names its cause for the client. The
// server answers it with a Proxy-Status header whose details parameter is
// Details. Wrap it in a RetryAfterError when the cause is temporary.
type CauseError struct {
	// Err is the refusal; errors.Is and errors.As see through to it.
	Err error
	// ErrorType is the RFC 9209 error type. Empty means the server picks
	// one from the response status.
	ErrorType string
	// Details names the cause in a few words. The client reads it, so it
	// never names a connector, credential, VPC, address or host.
	Details string
}

func (e *CauseError) Error() string { return e.Err.Error() }

func (e *CauseError) Unwrap() error { return e.Err }

// WithCause wraps err in a CauseError with details and, when after is
// positive, a RetryAfterError. An err that already names a cause or a retry
// time keeps them, so a cause found further down, such as the authority's,
// reaches the client.
func WithCause(err error, details string, after time.Duration) error {
	if err == nil {
		return nil
	}
	if _, ok := errors.AsType[*CauseError](err); !ok {
		err = &CauseError{Err: err, Details: details}
	}
	if _, ok := errors.AsType[*RetryAfterError](err); !ok && after > 0 {
		err = &RetryAfterError{Err: err, After: after}
	}
	return err
}

// proxyStatus is the Proxy-Status header value naming errorType and details.
func proxyStatus(errorType, details string) string {
	var b strings.Builder
	b.WriteString(ProxyName)
	if errorType != "" {
		b.WriteString("; error=")
		b.WriteString(errorType)
	}
	if details != "" {
		b.WriteString(`; details="`)
		for _, r := range details {
			switch {
			case r == '"' || r == '\\':
				b.WriteByte('\\')
				b.WriteRune(r)
			case r < 0x20 || r > 0x7e:
				// A structured-field string holds printable ASCII only.
				b.WriteByte('?')
			default:
				b.WriteRune(r)
			}
		}
		b.WriteByte('"')
	}
	return b.String()
}

// defaultErrorType is the RFC 9209 error type of a refusal with status and
// outcome that names none itself.
func defaultErrorType(status int, outcome string) string {
	switch {
	case outcome == outcomeMTU || outcome == outcomeMTUBackoff:
		return ProxyErrorPathMTU
	case outcome == outcomeLimited:
		return ProxyErrorLimit
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return ProxyErrorDenied
	case status == http.StatusServiceUnavailable:
		return ProxyErrorUnavailable
	case status >= 400 && status < 500:
		return ProxyErrorRequest
	}
	return ProxyErrorInternal
}

// setProxyStatus sets the Proxy-Status header of a refusal. A CauseError in
// err gives its details and error type; otherwise reason is the details.
func setProxyStatus(h http.Header, status int, outcome, reason string, err error) {
	details, errorType := reason, ""
	if c, ok := errors.AsType[*CauseError](err); ok {
		if c.Details != "" {
			details = c.Details
		}
		errorType = c.ErrorType
	}
	if errorType == "" {
		errorType = defaultErrorType(status, outcome)
	}
	h.Set("Proxy-Status", proxyStatus(errorType, details))
}

// setRetryAfter sets the Retry-After header of a refusal to after.
func setRetryAfter(h http.Header, after time.Duration) {
	h.Set("Retry-After", FormatRetryAfter(after))
}
