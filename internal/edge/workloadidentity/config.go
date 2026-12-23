// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package workloadidentity

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// MaxConfigBytes is the largest configuration LoadConfig accepts: the size
// limit of the ConfigMap that carries it.
const MaxConfigBytes = 1 << 20

// maxIssuerLifetime is the longest lifetime, in seconds, an issuer may
// allow its tokens or its device credentials: one day, the issuer API's own
// limit. Token expiry bounds how long a session outlives its issuer's
// revocation, so a configuration that allows longer is refused.
const maxIssuerLifetime = 24 * 60 * 60

// reservedClaims are the claims Verify checks on their own, which an issuer
// can't also require, as the issuer API refuses them.
var reservedClaims = map[string]bool{"iss": true, "aud": true, "exp": true, "nbf": true, "iat": true, "jti": true}

// Config is one network's admission configuration. Only LoadConfig builds a
// usable Config, and Verify refuses every credential against any other.
type Config struct {
	// Network names the network the configuration admits to.
	Network NetworkRef
	// Audiences are the values a token may carry in "aud": one for each
	// endpoint the network is served on, each naming that endpoint's host.
	// Verify accepts only those on the host a request was sent to.
	Audiences []string
	// Revision increases with each change the renderer makes.
	Revision int64
	// RenderedAt is when the renderer last wrote the configuration. The
	// renderer refreshes it even when nothing changed, so a reader can tell a
	// quiet renderer from a stopped one.
	RenderedAt time.Time

	loaded  bool
	issuers map[string]*issuer
	rules   []rule
	// hosts holds each audience's host, lowercase, in the order of Audiences.
	hosts []string
	// tenant is the path every audience has.
	tenant string
}

// Tenant names whose network the configuration is for: the path all its
// audiences have, such as "/projects/<project UID>". Two networks of one
// project have the same.
func (c *Config) Tenant() string { return c.tenant }

// NetworkRef names a network.
type NetworkRef struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
}

// issuer is one registered issuer whose tokens may be accepted.
type issuer struct {
	name             string
	keys             []verifyingKey
	maxTokenLifetime int64
	// maxDeviceCredentialLifetime is zero when the issuer's device
	// credentials are refused.
	maxDeviceCredentialLifetime int64
	requiredClaims              []requiredClaim
	// claimsDigest is a digest of requiredClaims, which a session admitted
	// under them keeps (IssuerClaimsDigest).
	claimsDigest string
}

// requiredClaim is a top-level claim a token must carry, with exactly this
// string value.
type requiredClaim struct {
	name, value string
}

// rule grants routes to the workloads of one issuer.
type rule struct {
	name   string
	issuer string
	routes []netip.Prefix
}

// configFile is the configuration's serialized form.
type configFile struct {
	Network NetworkRef `json:"network"`
	// Audience is one endpoint's audience; Audiences lists several. A
	// configuration may use either, or both.
	Audience   string       `json:"audience,omitempty"`
	Audiences  []string     `json:"audiences,omitempty"`
	Revision   int64        `json:"revision"`
	RenderedAt time.Time    `json:"renderedAt"`
	Issuers    []issuerFile `json:"issuers"`
	Rules      []ruleFile   `json:"rules"`
}

type issuerFile struct {
	// UID tells a re-created issuer apart from an earlier one of the same
	// name. Admission doesn't use it yet.
	UID                                string            `json:"uid"`
	Issuer                             string            `json:"issuer"`
	Keys                               json.RawMessage   `json:"keys"`
	MaxTokenLifetimeSeconds            int64             `json:"maxTokenLifetimeSeconds"`
	RequiredClaims                     map[string]string `json:"requiredClaims,omitempty"`
	DeviceCredentialMaxLifetimeSeconds *int64            `json:"deviceCredentialMaxLifetimeSeconds,omitempty"`
}

type ruleFile struct {
	Name    string      `json:"name"`
	Subject subjectFile `json:"subject"`
	Grant   grantFile   `json:"grant"`
}

type subjectFile struct {
	Issuer string            `json:"issuer"`
	Claims []json.RawMessage `json:"claims,omitempty"`
}

type grantFile struct {
	Routes []string `json:"routes"`
}

// LoadConfig parses and checks one network's configuration. It refuses the
// whole configuration when any part is unusable, so the caller can keep the
// last good one, and a renderer can rely on every listed key and rule being
// used.
func LoadConfig(data []byte) (*Config, error) {
	if len(data) > MaxConfigBytes {
		return nil, fmt.Errorf("load configuration: %d bytes is over the limit of %d", len(data), MaxConfigBytes)
	}
	var file configFile
	if err := decodeStrict(data, &file); err != nil {
		return nil, fmt.Errorf("decode configuration: %w", err)
	}
	if n := file.Network; n.Namespace == "" || n.Name == "" || n.UID == "" {
		return nil, errors.New("load configuration: the network's namespace, name and UID are required")
	}
	if file.Revision < 0 {
		return nil, errors.New("load configuration: the revision is negative")
	}
	audiences, hosts, tenant, err := loadAudiences(file.Audience, file.Audiences)
	if err != nil {
		return nil, fmt.Errorf("load configuration: %w", err)
	}
	if file.RenderedAt.IsZero() {
		return nil, errors.New("load configuration: renderedAt is missing")
	}
	cfg := &Config{
		Network:    file.Network,
		Audiences:  audiences,
		hosts:      hosts,
		tenant:     tenant,
		Revision:   file.Revision,
		RenderedAt: file.RenderedAt,
		loaded:     true,
		issuers:    make(map[string]*issuer, len(file.Issuers)),
		rules:      make([]rule, 0, len(file.Rules)),
	}
	for _, f := range file.Issuers {
		iss, err := loadIssuer(f)
		if err != nil {
			return nil, fmt.Errorf("load issuer %q: %w", f.Issuer, err)
		}
		if _, ok := cfg.issuers[iss.name]; ok {
			return nil, fmt.Errorf("load issuer %q: it is listed twice", iss.name)
		}
		cfg.issuers[iss.name] = iss
	}
	names := make(map[string]bool, len(file.Rules))
	for _, f := range file.Rules {
		r, err := loadRule(f)
		if err != nil {
			return nil, fmt.Errorf("load rule %q: %w", f.Name, err)
		}
		if names[r.name] {
			return nil, fmt.Errorf("load rule %q: it is listed twice", r.name)
		}
		names[r.name] = true
		cfg.rules = append(cfg.rules, r)
	}
	return cfg, nil
}

// LoadWithNetwork adds network to configuration, a network's configuration as
// its writer renders it, and loads the result. It returns the bytes a cell's
// follower reads and the configuration they load as. Only the cell knows the
// VPC's UID, so a configuration that names its network itself is refused. The
// writer's bytes are kept as they are, with network as the first member.
func LoadWithNetwork(configuration []byte, network NetworkRef) ([]byte, *Config, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(configuration, &members); err != nil || members == nil {
		return nil, nil, errors.New("the configuration is not a JSON object")
	}
	for name := range members {
		// encoding/json matches member names in any letter case, and the last
		// of two wins, so "Network" would replace what the cell adds.
		if strings.EqualFold(name, "network") {
			return nil, nil, errors.New("the configuration names its network, which the cell adds")
		}
	}
	ref, err := json.Marshal(network)
	if err != nil {
		return nil, nil, err
	}
	body := bytes.TrimLeft(configuration, " \t\r\n")[1:]
	var out bytes.Buffer
	out.WriteString(`{"network":`)
	out.Write(ref)
	if len(members) > 0 {
		out.WriteByte(',')
	}
	out.Write(body)
	cfg, err := LoadConfig(out.Bytes())
	if err != nil {
		return nil, nil, err
	}
	if cfg.Network != network {
		return nil, nil, errors.New("the configuration names its network, which the cell adds")
	}
	return out.Bytes(), cfg, nil
}

// CheckIssuer checks entry, one member of a configuration's issuers, as
// LoadConfig does: its URL, lifetimes, required claims and key set. One
// unusable issuer refuses the whole configuration, so a writer leaves out an
// issuer CheckIssuer refuses. Two entries for one issuer also refuse it, which
// only LoadConfig sees.
func CheckIssuer(entry []byte) error {
	var f issuerFile
	if err := decodeStrict(entry, &f); err != nil {
		return fmt.Errorf("decode issuer: %w", err)
	}
	if _, err := loadIssuer(f); err != nil {
		return fmt.Errorf("load issuer %q: %w", f.Issuer, err)
	}
	return nil
}

// loadAudiences checks a configuration's audiences, one and a list together,
// and returns them with each one's host, and the path they share. Each must be
// an https URL with a host, since Verify matches it to the host a request was
// sent to, and all must have one path, since it names whose network it is.
func loadAudiences(one string, list []string) ([]string, []string, string, error) {
	var audiences, hosts []string
	var tenant string
	if one != "" {
		list = append([]string{one}, list...)
	}
	seen := make(map[string]bool, len(list))
	for _, audience := range list {
		u, err := url.Parse(audience)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" {
			return nil, nil, "", fmt.Errorf("the audience %q is not an https URL with a host", audience)
		}
		if path := strings.TrimSuffix(u.EscapedPath(), "/"); len(audiences) == 0 {
			tenant = path
		} else if path != tenant {
			return nil, nil, "", fmt.Errorf("the audiences %q and %q have different paths", audiences[0], audience)
		}
		if seen[audience] {
			return nil, nil, "", fmt.Errorf("the audience %q is listed twice", audience)
		}
		seen[audience] = true
		audiences = append(audiences, audience)
		hosts = append(hosts, strings.ToLower(u.Hostname()))
	}
	if len(audiences) == 0 {
		return nil, nil, "", errors.New("the audience is empty")
	}
	return audiences, hosts, tenant, nil
}

// audiencesFor returns the audiences a token may carry on a request sent to
// host: those that name host, or all of them when host is empty, which Verify
// allows only with Request.AnyAudience.
func (c *Config) audiencesFor(host string) []string {
	if host == "" {
		return c.Audiences
	}
	var out []string
	for i, h := range c.hosts {
		if h == strings.ToLower(host) {
			out = append(out, c.Audiences[i])
		}
	}
	return out
}

func loadIssuer(f issuerFile) (*issuer, error) {
	if f.Issuer == "" {
		return nil, errors.New("the issuer is empty")
	}
	if u, err := url.Parse(f.Issuer); err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, errors.New("the issuer is not an https URL with a host")
	}
	if f.MaxTokenLifetimeSeconds <= 0 || f.MaxTokenLifetimeSeconds > maxIssuerLifetime {
		return nil, fmt.Errorf("maxTokenLifetimeSeconds must be from 1 to %d", maxIssuerLifetime)
	}
	// Without the setting, the issuer's device credentials are refused.
	if life := f.DeviceCredentialMaxLifetimeSeconds; life != nil && (*life <= 0 || *life > maxIssuerLifetime) {
		return nil, fmt.Errorf("deviceCredentialMaxLifetimeSeconds must be from 1 to %d when set", maxIssuerLifetime)
	}
	iss := &issuer{name: f.Issuer, maxTokenLifetime: f.MaxTokenLifetimeSeconds}
	if life := f.DeviceCredentialMaxLifetimeSeconds; life != nil {
		iss.maxDeviceCredentialLifetime = *life
	}
	keys, err := loadKeySet(f.Keys)
	if err != nil {
		return nil, err
	}
	iss.keys = keys
	iss.requiredClaims = make([]requiredClaim, 0, len(f.RequiredClaims))
	for name, value := range f.RequiredClaims {
		switch {
		case name == "":
			return nil, errors.New("a required claim has no name")
		case reservedClaims[name]:
			return nil, fmt.Errorf("the claim %q is checked on its own, and can't also be required", name)
		}
		iss.requiredClaims = append(iss.requiredClaims, requiredClaim{name: name, value: value})
	}
	sort.Slice(iss.requiredClaims, func(i, j int) bool {
		return iss.requiredClaims[i].name < iss.requiredClaims[j].name
	})
	iss.claimsDigest = digestClaims(iss.requiredClaims)
	return iss, nil
}

// digestClaims returns the SHA-256 digest, base64url, of claims, which are
// sorted by name. Each name and value is hashed as a netstring ("5:hello,"),
// so two lists share a digest only when they hold the same claims.
func digestClaims(claims []requiredClaim) string {
	h := sha256.New()
	for _, c := range claims {
		for _, s := range []string{c.name, c.value} {
			h.Write([]byte(strconv.Itoa(len(s)) + ":" + s + ","))
		}
	}
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// loadRule parses one rule. A rule may name an issuer the configuration
// doesn't list: it then matches nothing, so a render that drops an issuer
// before its rules still loads, and stops admitting that issuer's workloads.
func loadRule(f ruleFile) (rule, error) {
	if f.Name == "" {
		return rule{}, errors.New("the name is empty")
	}
	if len(f.Subject.Claims) > 0 {
		return rule{}, errors.New("rules on claims are not supported yet")
	}
	if f.Subject.Issuer == "" {
		return rule{}, errors.New("its subject names no issuer")
	}
	if len(f.Grant.Routes) == 0 {
		return rule{}, errors.New("it grants no routes")
	}
	r := rule{name: f.Name, issuer: f.Subject.Issuer, routes: make([]netip.Prefix, 0, len(f.Grant.Routes))}
	for _, route := range f.Grant.Routes {
		prefix, err := netip.ParsePrefix(route)
		if err != nil {
			return rule{}, fmt.Errorf("parse route %q: %w", route, err)
		}
		if prefix != prefix.Masked() {
			return rule{}, fmt.Errorf("parse route %q: host bits are set", route)
		}
		if !prefix.Addr().Is6() || prefix.Addr().Is4In6() {
			return rule{}, fmt.Errorf("parse route %q: only IPv6 routes are granted", route)
		}
		r.routes = append(r.routes, prefix)
	}
	return r, nil
}

// decodeStrict decodes one JSON value into v, refusing unknown fields and any
// data after the value.
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	return expectEnd(dec)
}

// expectEnd reports an error unless dec has no more input.
func expectEnd(dec *json.Decoder) error {
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("unexpected data after the JSON value")
	}
	return nil
}
