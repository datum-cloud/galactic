// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadidentity_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"maps"
	"slices"
	"testing"

	"go.datum.net/galactic/pkg/workloadidentity"
)

const (
	audience  = "https://gateway.example/projects/project-1"
	audience2 = "https://gateway-2.example/projects/project-1"
	issuerURL = "https://issuer.example"
	day       = 24 * 60 * 60

	// The members of an issuer entry the tests change.
	memberIssuer = "issuer"
	memberKeys   = "keys"
)

// issuer returns an issuer entry with a new Ed25519 key, with edits applied.
func issuer(t *testing.T, edits map[string]any) map[string]any {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": "k1",
		"x": base64.RawURLEncoding.EncodeToString(public)}
	entry := map[string]any{"uid": "issuer-uid", memberIssuer: issuerURL, "maxTokenLifetimeSeconds": 300,
		memberKeys: map[string]any{memberKeys: []any{key}}}
	maps.Copy(entry, edits)
	return entry
}

// configuration returns a configuration as its writer renders it, without
// network, with issuers and one rule for the first.
func configuration(issuers ...map[string]any) map[string]any {
	return map[string]any{
		"audiences":  []string{audience, audience2},
		"revision":   7,
		"renderedAt": "2026-12-01T10:00:00Z",
		"issuers":    issuers,
		"rules": []any{map[string]any{"name": "WorkloadIdentityIssuer/issuer",
			"subject": map[string]any{memberIssuer: issuerURL},
			"grant":   map[string]any{"routes": []string{"fd20:a1b:2c3d::/48"}}}},
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestCheckConfigurationReturnsItsRevisionAndAudiences(t *testing.T) {
	entry := issuer(t, map[string]any{"deviceCredentialMaxLifetimeSeconds": day})
	if err := workloadidentity.CheckIssuer(mustJSON(t, entry)); err != nil {
		t.Fatalf("CheckIssuer: %v", err)
	}
	summary, err := workloadidentity.CheckConfiguration(mustJSON(t, configuration(entry)))
	if err != nil {
		t.Fatalf("CheckConfiguration: %v", err)
	}
	if summary.Revision != 7 || !slices.Equal(summary.Audiences, []string{audience, audience2}) {
		t.Fatalf("summary = %+v", summary)
	}
}

func TestCheckIssuerRefusesWhatACellRefuses(t *testing.T) {
	for name, edits := range map[string]map[string]any{
		"AnHTTPIssuer":                      {memberIssuer: "http://issuer.example"},
		"ATokenLifetimeOverADay":            {"maxTokenLifetimeSeconds": day + 1},
		"ADeviceCredentialLifetimeOverADay": {"deviceCredentialMaxLifetimeSeconds": day + 1},
		"ARequiredClaimOnAud":               {"requiredClaims": map[string]string{"aud": "x"}},
		"AnEmptyKeySet":                     {memberKeys: map[string]any{memberKeys: []any{}}},
		"ASymmetricKey": {memberKeys: map[string]any{memberKeys: []any{
			map[string]any{"kty": "oct", "k": base64.RawURLEncoding.EncodeToString(make([]byte, 32))}}}},
		"AnUnknownMember": {"extra": true},
	} {
		t.Run(name, func(t *testing.T) {
			entry := issuer(t, edits)
			if err := workloadidentity.CheckIssuer(mustJSON(t, entry)); err == nil {
				t.Fatal("CheckIssuer accepted an issuer a cell refuses")
			}
			if _, err := workloadidentity.CheckConfiguration(mustJSON(t, configuration(entry))); err == nil {
				t.Fatal("CheckConfiguration accepted a configuration listing the issuer")
			}
		})
	}
}

func TestCheckConfigurationRefusesWhatACellRefuses(t *testing.T) {
	named := func(member string) []byte {
		c := configuration(issuer(t, nil))
		c[member] = map[string]string{"namespace": "a", "name": "b", "uid": "c"}
		return mustJSON(t, c)
	}
	unrendered := configuration(issuer(t, nil))
	delete(unrendered, "renderedAt")
	entry := issuer(t, nil)
	for name, data := range map[string][]byte{
		"NamesItsNetwork":              named("network"),
		"NamesItsNetworkInAnotherCase": named("Network"),
		// Each entry passes CheckIssuer; listed twice, they refuse the whole.
		"AnIssuerListedTwice": mustJSON(t, configuration(entry, entry)),
		"NoRenderedAt":        mustJSON(t, unrendered),
		"NotAnObject":         []byte(`[]`),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := workloadidentity.CheckConfiguration(data); err == nil {
				t.Fatal("CheckConfiguration accepted a configuration a cell refuses")
			}
		})
	}
}
