// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadidentity

import (
	"cmp"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"slices"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

const (
	// Leeway is the clock skew tolerated on a token's "exp", "iat" and "nbf".
	Leeway = 30 * time.Second
	// MaxConfigAge is how long a configuration is used after it was last
	// rendered. Past it, Verify refuses new admissions; sessions already
	// admitted run to their deadlines.
	MaxConfigAge = time.Hour
	// MaxTokenIDBytes is the longest token ID ("jti") accepted.
	MaxTokenIDBytes = 256

	leewaySeconds = int64(Leeway / time.Second)
	// maxTimestamp is the last second of the year 9999. Later times are
	// refused, which also keeps the time arithmetic from overflowing.
	maxTimestamp = 253402300799
)

// Request is one credential to check.
type Request struct {
	// Credential is the token from the request's Authorization: Bearer
	// header.
	Credential string
	// Host is the host the request was sent to, without its port. A token
	// must name one of the configuration's audiences on that host, so a token
	// for one endpoint isn't accepted on another, nor on a host the
	// configuration doesn't list. An empty Host is refused unless AnyAudience
	// is set.
	Host string
	// AnyAudience accepts a token for any of the configuration's audiences
	// when Host is empty. It is for conformance runners whose cases name no
	// host; the provider never sets it. Without it, an empty Host is refused.
	AnyAudience bool
	// Now is the time to check the credential at.
	Now time.Time
	// ProveKey checks that the request proved possession of the key a
	// device credential names, returning nil when it did. The transport
	// supplies it, since each proves keys its own way. Without it, a
	// credential that names a key is refused.
	ProveKey func(ConfirmedKey) error
}

// ConfirmedKey is the key a device credential names in its "cnf" claim
// (RFC 7800).
type ConfirmedKey struct {
	// Public is the key, as go-jose decodes it: *ecdsa.PublicKey,
	// ed25519.PublicKey or *rsa.PublicKey.
	Public crypto.PublicKey
	// Thumbprint is the key's RFC 7638 thumbprint, with SHA-256.
	Thumbprint []byte
}

// Decision is what an accepted credential established.
type Decision struct {
	// Issuer is the token's "iss".
	Issuer string
	// Subject is the token's "sub", or empty when it has none.
	Subject string
	// TokenID is the token's "jti". The caller spends it with
	// SpentTokenIDs, so that the token is accepted once. It is empty for a
	// device credential, whose token ID is never spent: the proof binds each
	// use to its connection instead.
	TokenID string
	// KeyThumbprint is a device credential's confirmed key's RFC 7638
	// thumbprint, base64url, and empty for a bearer token.
	KeyThumbprint string
	// SigningKey is the RFC 7638 thumbprint, base64url, of the issuer's key
	// that verified the credential's signature. A caller holding an admitted
	// session rechecks it with IssuerKeyListed: a session whose signing key
	// has left its issuer's key set ends, as one whose issuer has left the
	// configuration does.
	SigningKey string
	// Routes are the union of the matched rules' routes, sorted.
	Routes []netip.Prefix
	// Rules are the names of the rules that matched, in configuration order.
	Rules []string
	// Deadline is the token's expiry, when the session must end.
	Deadline time.Time
}

// Verify checks a bearer token against one network's configuration.
//
// The token must be signed by a key of a listed issuer, with the algorithm
// that key fixes, and must name one of the configuration's audiences on
// req.Host, or any of them only when req.AnyAudience is set and Host is
// empty. Its "exp" and "iat" are required, with Leeway on each time, and its
// lifetime must be within its issuer's maximum. It must carry its issuer's
// required claims and a token ID. A device credential, a token that names a
// key in "cnf", needs no token ID: its issuer must allow device credentials,
// its lifetime must be within that maximum, and req.ProveKey must find the
// request proved the key. A token that matches no rule is refused. A
// configuration rendered more than MaxConfigAge ago, or stamped more than
// Leeway in the future, refuses every token.
//
// On refusal, the error is a RefusalError with a fixed reason.
func Verify(cfg *Config, req Request) (Decision, error) {
	if cfg == nil || !cfg.loaded {
		return Decision{}, errNoConfiguration
	}
	// A configuration stamped in the future is refused too, or a wrong
	// stamp would keep it in use past the bound.
	if age := req.Now.Sub(cfg.RenderedAt); age > MaxConfigAge || age < -Leeway {
		return Decision{}, errStaleConfiguration
	}
	tok, err := parseToken(req.Credential)
	if err != nil {
		return Decision{}, err
	}
	iss, signing, err := cfg.signer(tok)
	if err != nil {
		return Decision{}, err
	}
	key, device, err := confirmedKey(tok.claims)
	if err != nil {
		return Decision{}, err
	}
	maxLifetime := iss.maxTokenLifetime
	if device {
		switch {
		case req.ProveKey == nil:
			return Decision{}, errProofRequired
		case iss.maxDeviceCredentialLifetime == 0:
			return Decision{}, errNoDeviceCredentials
		}
		maxLifetime = iss.maxDeviceCredentialLifetime
	}
	if req.Host == "" && !req.AnyAudience {
		return Decision{}, errWrongAudience
	}
	expiry, err := checkClaims(tok.claims, cfg.audiencesFor(req.Host), iss, maxLifetime, req.Now.Unix())
	if err != nil {
		return Decision{}, err
	}
	var tokenID, thumbprint string
	if device {
		if err := req.ProveKey(key); err != nil {
			return Decision{}, errProofInvalid
		}
		thumbprint = base64.RawURLEncoding.EncodeToString(key.Thumbprint)
	} else if tokenID, err = tokenIDClaim(tok.claims); err != nil {
		return Decision{}, err
	}
	subject, err := subjectClaim(tok.claims)
	if err != nil {
		return Decision{}, err
	}
	routes, rules := cfg.grant(iss.name)
	if len(rules) == 0 {
		return Decision{}, errNoMatchingRule
	}
	return Decision{
		Issuer:        iss.name,
		Subject:       subject,
		TokenID:       tokenID,
		KeyThumbprint: thumbprint,
		SigningKey:    signing.thumbprint,
		Routes:        routes,
		Rules:         rules,
		Deadline:      time.Unix(expiry, 0).UTC(),
	}, nil
}

// confirmedKey reads a device credential's "cnf" claim, an object whose one
// member, "jwk", is a public key (RFC 7800, section 3.2). It reports false
// when the token has no "cnf".
func confirmedKey(claims map[string]any) (ConfirmedKey, bool, error) {
	value, ok := claims[claimConfirm]
	if !ok {
		return ConfirmedKey{}, false, nil
	}
	cnf, ok := value.(map[string]any)
	if !ok || len(cnf) != 1 || cnf[memberConfirmedKey] == nil {
		return ConfirmedKey{}, true, errMalformed
	}
	data, err := json.Marshal(cnf[memberConfirmedKey])
	if err != nil {
		return ConfirmedKey{}, true, errMalformed
	}
	var jwk jose.JSONWebKey
	if err := jwk.UnmarshalJSON(data); err != nil || !jwk.Valid() || !jwk.IsPublic() {
		return ConfirmedKey{}, true, errMalformed
	}
	thumbprint, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		return ConfirmedKey{}, true, errMalformed
	}
	return ConfirmedKey{Public: jwk.Key, Thumbprint: thumbprint}, true, nil
}

// signer returns the listed issuer named in the token's "iss", and the key
// the token selects, if that key signed it.
func (c *Config) signer(tok *token) (*issuer, *verifyingKey, error) {
	name, ok := tok.claims[claimIssuer].(string)
	if !ok {
		return nil, nil, errUnknownIssuer
	}
	iss, ok := c.issuers[name]
	if !ok {
		return nil, nil, errUnknownIssuer
	}
	var key *verifyingKey
	switch {
	case tok.hasKID:
		for i := range iss.keys {
			if iss.keys[i].hasKID && iss.keys[i].kid == tok.kid {
				key = &iss.keys[i]
				break
			}
		}
	case len(iss.keys) == 1:
		key = &iss.keys[0]
	}
	if key == nil {
		return nil, nil, errUnknownKey
	}
	if tok.alg != key.alg || !key.verify(tok.compact) {
		return nil, nil, errBadSignature
	}
	return iss, key, nil
}

// IssuerRoutes returns the routes the configuration's rules grant to the
// workloads of the issuer named issuerName, and whether that issuer is listed
// at all. A caller holding an admitted session uses it to recheck the session
// against a newer configuration, without the session's token.
func (c *Config) IssuerRoutes(issuerName string) ([]netip.Prefix, bool) {
	if c == nil || !c.loaded {
		return nil, false
	}
	if _, ok := c.issuers[issuerName]; !ok {
		return nil, false
	}
	routes, _ := c.grant(issuerName)
	return routes, true
}

// IssuerKeyListed reports whether the issuer named issuerName is listed and its
// key set still holds the key whose RFC 7638 thumbprint is signingKey
// (Decision.SigningKey). A caller holding an admitted session uses it to
// recheck the session against a newer configuration. It compares the key, not
// its "kid", so a key published again under another "kid" keeps its sessions.
func (c *Config) IssuerKeyListed(issuerName, signingKey string) bool {
	if c == nil || !c.loaded || signingKey == "" {
		return false
	}
	iss, ok := c.issuers[issuerName]
	if !ok {
		return false
	}
	for i := range iss.keys {
		if iss.keys[i].thumbprint == signingKey {
			return true
		}
	}
	return false
}

// IssuerClaimsDigest returns a digest of the required claims of the issuer
// named issuerName, and whether that issuer is listed. A caller holding an
// admitted session records the digest from the configuration that admitted it,
// and compares it at each recheck: it no longer holds the session's token, so
// a session admitted under other required claims ends, and its client joins
// again under the current ones.
func (c *Config) IssuerClaimsDigest(issuerName string) (string, bool) {
	if c == nil || !c.loaded {
		return "", false
	}
	iss, ok := c.issuers[issuerName]
	if !ok {
		return "", false
	}
	return iss.claimsDigest, true
}

// IssuerRules returns the names of the rules that select the issuer named
// issuerName, in configuration order, and whether that issuer is listed. A
// caller holding an admitted session rechecks that every rule that admitted
// it (Decision.Rules) is still listed: a session whose rule was removed, or
// replaced by one of another name, ends.
func (c *Config) IssuerRules(issuerName string) ([]string, bool) {
	if c == nil || !c.loaded {
		return nil, false
	}
	if _, ok := c.issuers[issuerName]; !ok {
		return nil, false
	}
	_, names := c.grant(issuerName)
	return names, true
}

// grant returns the union of the routes of the rules that select issuer, and
// those rules' names.
func (c *Config) grant(issuerName string) ([]netip.Prefix, []string) {
	var routes []netip.Prefix
	var names []string
	for _, r := range c.rules {
		if r.issuer != issuerName {
			continue
		}
		names = append(names, r.name)
		routes = append(routes, r.routes...)
	}
	slices.SortFunc(routes, func(a, b netip.Prefix) int {
		if order := a.Addr().Compare(b.Addr()); order != 0 {
			return order
		}
		return cmp.Compare(a.Bits(), b.Bits())
	})
	return slices.Compact(routes), names
}

// checkClaims checks the audience, the times, the lifetime against
// maxLifetime and the issuer's required claims, and returns "exp".
func checkClaims(claims map[string]any, audiences []string, iss *issuer, maxLifetime, now int64) (int64, error) {
	if !audienceMatches(claims[claimAudience], audiences) {
		return 0, errWrongAudience
	}
	expiry, ok, err := timeClaim(claims, claimExpiry)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, errMissingClaim
	}
	issuedAt, ok, err := timeClaim(claims, claimIssuedAt)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, errMissingClaim
	}
	if expiry <= issuedAt {
		return 0, errMalformed
	}
	if now > expiry+leewaySeconds {
		return 0, errExpired
	}
	if issuedAt > now+leewaySeconds {
		return 0, errNotYetValid
	}
	notBefore, ok, err := timeClaim(claims, claimNotBefore)
	if err != nil {
		return 0, err
	}
	if ok && notBefore > now+leewaySeconds {
		return 0, errNotYetValid
	}
	if expiry-issuedAt > maxLifetime {
		return 0, errLifetimeTooLong
	}
	for _, required := range iss.requiredClaims {
		value, ok := claims[required.name]
		if !ok {
			return 0, errMissingClaim
		}
		if s, isString := value.(string); !isString || s != required.value {
			return 0, errClaimMismatch
		}
	}
	return expiry, nil
}

// audienceMatches reports whether "aud", a string or a list of strings, names
// one of audiences. A list holding anything but strings names none: RFC 7519,
// section 4.1.3, allows only strings there.
func audienceMatches(value any, audiences []string) bool {
	switch aud := value.(type) {
	case string:
		return slices.Contains(audiences, aud)
	case []any:
		named := false
		for _, entry := range aud {
			s, ok := entry.(string)
			if !ok {
				return false
			}
			named = named || slices.Contains(audiences, s)
		}
		return named
	}
	return false
}

// timeClaim returns a time claim, which must be a whole number of seconds
// since the Unix epoch, from 0 to maxTimestamp.
func timeClaim(claims map[string]any, name string) (int64, bool, error) {
	value, ok := claims[name]
	if !ok {
		return 0, false, nil
	}
	number, ok := value.(json.Number)
	if !ok {
		return 0, false, errMalformed
	}
	seconds, err := number.Int64()
	if err != nil || seconds < 0 || seconds > maxTimestamp {
		return 0, false, errMalformed
	}
	return seconds, true, nil
}

// tokenIDClaim returns the required token ID, a string of 1 to
// MaxTokenIDBytes bytes.
func tokenIDClaim(claims map[string]any) (string, error) {
	value, ok := claims[claimTokenID]
	if !ok {
		return "", errMissingClaim
	}
	id, ok := value.(string)
	if !ok || id == "" || len(id) > MaxTokenIDBytes {
		return "", errMalformed
	}
	return id, nil
}

// subjectClaim returns "sub", which must be a string when present.
func subjectClaim(claims map[string]any) (string, error) {
	value, ok := claims[claimSubject]
	if !ok {
		return "", nil
	}
	subject, ok := value.(string)
	if !ok {
		return "", errMalformed
	}
	return subject, nil
}
