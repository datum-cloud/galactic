// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	cloudv1alpha1 "go.datum.net/galactic/api/cloud/v1alpha1"
	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/masque"
)

// authorizeAttempts bounds how often Authorize sends one call, with one
// nonce, after a transport failure.
const authorizeAttempts = 2

// maxResponse bounds an answer the client reads: a grant with MaxRoutes
// routes fits well within it.
const maxResponse = 64 << 10

// Client is the provider side of the authority: a masque.Authorizer that
// calls a Server over HTTPS as the pod its ServiceAccount token is bound to.
type Client struct {
	Reader client.Reader
	// URL is the authority's base URL, https://host:port.
	URL string
	// TokenFile holds the pod's projected ServiceAccount token for the
	// authority's audience. It is reread on every call, so a rotated token
	// is used once the kubelet writes it.
	TokenFile string
	// CAFile holds the PEM roots the authority's certificate must chain to.
	// It is reread when it changes, so roots rotate without a restart.
	CAFile string
	// Timeout bounds one call; zero means two seconds.
	Timeout time.Duration
	// Now stamps Authorize calls; nil means time.Now.
	Now func() time.Time

	mu        sync.Mutex
	transport *http.Transport
	caStamp   string
}

var _ masque.Authorizer = (*Client)(nil)

// Authorize implements masque.Authorizer.
func (c *Client) Authorize(ctx context.Context, credential, vpc string) (masque.Grant, error) {
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	req := AuthorizeRequest{Credential: credential, VPC: vpc, Nonce: rand.Text(), Issued: now(),
		EndpointRef: connectip.EndpointFromContext(ctx)}
	if isKeyToken(credential) {
		req.Authority = connectip.RequestHostFromContext(ctx)
	}
	var g Grant
	var err error
	for range authorizeAttempts {
		var sent bool
		sent, err = c.call(ctx, PathAuthorize, req, &g)
		if err == nil {
			return c.resolveGrant(ctx, &g)
		}
		if sent || ctx.Err() != nil {
			break
		}
	}
	return masque.Grant{}, err
}

// Refresh implements masque.Authorizer.
func (c *Client) Refresh(ctx context.Context, g masque.Grant) (masque.Grant, error) {
	var out Grant
	_, err := c.call(ctx, PathRefresh, RefreshRequest{
		Authorization: g.Authorization, Revision: g.Revision, Service: fromServiceRef(g.Service),
	}, &out)
	if err != nil {
		return masque.Grant{}, err
	}
	return c.resolveGrant(ctx, &out)
}

// Retire implements masque.Authorizer.
func (c *Client) Retire(ctx context.Context, g masque.Grant) error {
	_, err := c.call(ctx, PathRetire, RetireRequest{
		Authorization: g.Authorization, Service: fromServiceRef(g.Service),
	}, &struct{}{})
	return err
}

// call posts body to path and decodes a successful answer into out. It
// reports whether the server answered. A 401 wraps
// connectip.ErrUnauthenticated, a 403 connectip.ErrForbidden, and a 503 for
// a pending release connectip.ErrReleasePending in a
// connectip.RetryAfterError; any other failure is retryable. Every refusal
// passes the authority's reason on to the client in a connectip.CauseError,
// and a 503's Retry-After in a connectip.RetryAfterError.
func (c *Client) call(ctx context.Context, path string, body, out any) (bool, error) {
	timeout := c.Timeout
	if timeout == 0 {
		timeout = requestTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	token, err := os.ReadFile(c.TokenFile)
	if err != nil {
		return false, fmt.Errorf("read the authority token: %w", err)
	}
	transport, err := c.currentTransport()
	if err != nil {
		return false, err
	}
	b, err := json.Marshal(body)
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(c.URL, "/")+path,
		bytes.NewReader(b))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	if transport := connectip.TransportFromContext(ctx); transport != "" {
		req.Header.Set(HeaderTransport, transport)
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	resp, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		return false, fmt.Errorf("call the authority: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	r := io.LimitReader(resp.Body, maxResponse)
	if resp.StatusCode == http.StatusOK {
		if err := json.NewDecoder(r).Decode(out); err != nil {
			return true, fmt.Errorf("decode the authority's answer: %w", err)
		}
		return true, nil
	}
	return true, refusal(resp, r)
}

// refusal is the error of the authority's non-200 answer resp, whose body r
// holds. It names the authority's reason, or else the status, in a
// connectip.CauseError so the client learns why. A 503 for a pending
// release wraps connectip.ErrReleasePending, and waits minReleaseWait when
// the authority sends no Retry-After. Any 503's wait is kept within the
// bounds the authority itself applies, so a faulty answer cannot stall
// connectors.
func refusal(resp *http.Response, r io.Reader) error {
	var body errorBody
	_ = json.NewDecoder(r).Decode(&body)
	reason := body.Reason
	if !validReason(reason) {
		reason = ""
	}
	details := "authority: " + reason
	if reason == "" {
		details = fmt.Sprintf("authority answered %d", resp.StatusCode)
	}
	var err error
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		err = fmt.Errorf("authority: %w", connectip.ErrUnauthenticated)
	case http.StatusForbidden:
		err = fmt.Errorf("authority: %w", connectip.ErrForbidden)
	case http.StatusServiceUnavailable:
		switch reason {
		case ReasonPendingRelease:
			err = fmt.Errorf("authority: %w", connectip.ErrReleasePending)
		case outcomeTokenInUse:
			err = fmt.Errorf("authority: %w", connectip.ErrTokenInUse)
		default:
			err = fmt.Errorf("authority answered %s", resp.Status)
		}
	default:
		err = fmt.Errorf("authority answered %s", resp.Status)
	}
	if reason != "" {
		err = fmt.Errorf("%w: %s", err, reason)
	}
	var after time.Duration
	if resp.StatusCode == http.StatusServiceUnavailable {
		var ok bool
		after, ok = connectip.ParseRetryAfter(resp.Header.Get("Retry-After"))
		switch {
		case ok:
			after = min(max(after, minReleaseWait), maxReleaseWait)
		case reason == ReasonPendingRelease:
			after = minReleaseWait
		}
	}
	return connectip.WithCause(err, details, after)
}

// validReason reports whether reason is a short snake_case word, as every
// reason the authority sends is, so it is safe to pass on to a client.
func validReason(reason string) bool {
	if reason == "" || len(reason) > 64 {
		return false
	}
	for _, c := range reason {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// currentTransport returns a TLS 1.3 transport trusting the roots in CAFile,
// rebuilt when the file changed.
func (c *Client) currentTransport() (*http.Transport, error) {
	fi, err := os.Stat(c.CAFile)
	if err != nil {
		return nil, fmt.Errorf("stat the authority CA: %w", err)
	}
	stamp := fmt.Sprintf("%d/%d", fi.ModTime().UnixNano(), fi.Size())
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.transport != nil && stamp == c.caStamp {
		return c.transport, nil
	}
	pem, err := os.ReadFile(c.CAFile)
	if err != nil {
		return nil, fmt.Errorf("read the authority CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("the authority CA file holds no certificate")
	}
	if c.transport != nil {
		c.transport.CloseIdleConnections()
	}
	c.transport = &http.Transport{
		TLSClientConfig:     &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
	}
	c.caStamp = stamp
	return c.transport, nil
}

func toGrant(g *Grant) masque.Grant {
	return masque.Grant{
		EndpointRef: g.EndpointRef,
		Connector:   g.Connector, Principal: g.Connector, VPC: g.VPC, VPCUID: g.VPCUID, VPCID: g.VPCID,
		Service: masque.ServiceRef{Namespace: g.Service.Namespace, Name: g.Service.Name, UID: g.Service.UID},
		Prefix:  g.Prefix, Routes: g.Routes, NotAfter: g.NotAfter, Authorization: g.Authorization,
		Revision: g.Revision,
	}
}

func fromServiceRef(s masque.ServiceRef) ServiceRef {
	return ServiceRef{Namespace: s.Namespace, Name: s.Name, UID: s.UID}
}

func (c *Client) resolveGrant(ctx context.Context, grant *Grant) (masque.Grant, error) {
	if c.Reader == nil {
		return masque.Grant{}, errors.New("authority client requires an uncached reader")
	}
	var service galacticv1alpha1.EdgeService
	serviceKey := client.ObjectKey{Namespace: grant.Service.Namespace, Name: grant.Service.Name}
	if err := c.Reader.Get(ctx, serviceKey, &service); err != nil {
		return masque.Grant{}, err
	}
	if !activeReceipt(&service) || service.Annotations[AnnotationAuthorization] != grant.Authorization ||
		!service.DeletionTimestamp.IsZero() || service.Namespace+"/"+service.Spec.VPCRef.Name != grant.VPC {
		return masque.Grant{}, fmt.Errorf("%w: authorization service changed", connectip.ErrForbidden)
	}
	var vpc cloudv1alpha1.VPC
	vpcKey := client.ObjectKey{Namespace: service.Namespace, Name: service.Spec.VPCRef.Name}
	if err := c.Reader.Get(ctx, vpcKey, &vpc); err != nil {
		return masque.Grant{}, err
	}
	if string(vpc.UID) != service.Spec.VPCRef.UID || !vpc.DeletionTimestamp.IsZero() || vpc.Status.VPC != grant.VPCID {
		return masque.Grant{}, fmt.Errorf("%w: authorized VPC changed", connectip.ErrForbidden)
	}
	grant.Service.UID = string(service.UID)
	grant.VPCUID = string(vpc.UID)
	return toGrant(grant), nil
}
