// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
)

const (
	// templatePath is the path of the URI template a CONNECT-IP request
	// expands: any target and any IP protocol.
	templatePath = "/.well-known/masque/ip/*/*/"
	// vpcHeader selects the VPC the request joins.
	vpcHeader = "Galactic-VPC"
	// initialPacketSize is the QUIC packet size, large enough to carry a
	// 1280-byte IPv6 packet in one HTTP datagram.
	initialPacketSize = 1350
	// minMTU is IPv6's minimum link MTU.
	minMTU = 1280
)

// options are the flags every subcommand shares.
type options struct {
	endpoint       string
	server         string
	credentialFile string
	vpc            string
	caFile         string
	src            string
	mtu            uint32
	connectTimeout time.Duration
}

// session is one accepted CONNECT-IP request: the tunnel, the prefix the
// server assigned and the source address packets use.
type session struct {
	conn   *connectip.Conn
	qconn  *quic.Conn
	prefix netip.Prefix
	src    netip.Addr

	closeOnce sync.Once
}

// close ends the request and its QUIC connection. It may be called more
// than once.
func (s *session) close() {
	s.closeOnce.Do(func() {
		_ = s.conn.Close()
		_ = s.qconn.CloseWithError(0, "")
	})
}

// readCredential returns the credential in path with surrounding whitespace
// removed. An empty file is an error.
func readCredential(path string) (string, error) {
	if path == "" {
		return "", errors.New("--credential-file is required")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("could not read the credential: %w", err)
	}
	cred := strings.TrimSpace(string(b))
	if cred == "" {
		return "", fmt.Errorf("credential file %s is empty", path)
	}
	return cred, nil
}

// tlsConfig returns the TLS client settings for the endpoint's host: the CA
// in caFile when given, the system roots otherwise.
func (o *options) tlsConfig(host string) (*tls.Config, error) {
	cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS13, NextProtos: []string{http3.NextProtoH3}}
	if o.caFile == "" {
		return cfg, nil
	}
	pemBytes, err := os.ReadFile(o.caFile)
	if err != nil {
		return nil, fmt.Errorf("could not read the CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("CA file %s holds no PEM certificate", o.caFile)
	}
	cfg.RootCAs = roots
	return cfg, nil
}

// open sends one CONNECT-IP request over HTTP/3 and waits for its address
// assignment, for at most o.connectTimeout or until ctx is done. It reports
// the outcome on log. A refused request returns an error naming the
// response status.
func (o *options) open(ctx context.Context, log io.Writer) (*session, error) {
	if o.endpoint == "" || o.vpc == "" {
		return nil, errors.New("--endpoint and --vpc are required")
	}
	if o.mtu < minMTU {
		return nil, fmt.Errorf("--mtu %d: want at least %d", o.mtu, minMTU)
	}
	cred, err := readCredential(o.credentialFile)
	if err != nil {
		return nil, err
	}
	host, _, err := net.SplitHostPort(o.endpoint)
	if err != nil {
		return nil, fmt.Errorf("--endpoint: %w", err)
	}
	cfg, err := o.tlsConfig(host)
	if err != nil {
		return nil, err
	}
	tmpl, err := uritemplate.New("https://" + o.endpoint + templatePath)
	if err != nil {
		return nil, fmt.Errorf("could not build the URI template: %w", err)
	}
	server := o.server
	if server == "" {
		server = o.endpoint
	}

	ctx, cancel := context.WithTimeout(ctx, o.connectTimeout)
	defer cancel()
	qconn, err := quic.DialAddr(ctx, server, cfg,
		&quic.Config{EnableDatagrams: true, InitialPacketSize: initialPacketSize})
	if err != nil {
		return nil, fmt.Errorf("could not dial %s: %w", server, err)
	}
	// The request's response wait ignores ctx, so closing the connection
	// is what ends it on timeout or interrupt.
	stopClose := context.AfterFunc(ctx, func() { _ = qconn.CloseWithError(0, "") })
	defer stopClose()
	cc, err := (&connectip.Transport{}).NewClientConn(qconn)
	if err != nil {
		_ = qconn.CloseWithError(0, "")
		return nil, fmt.Errorf("could not start HTTP/3: %w", err)
	}
	req, err := connectip.NewRequest(ctx, tmpl)
	if err != nil {
		_ = qconn.CloseWithError(0, "")
		return nil, fmt.Errorf("could not build the request: %w", err)
	}
	req.Header().Set("Authorization", "Bearer "+cred)
	req.Header().Set(vpcHeader, o.vpc)
	conn, rsp, err := cc.Dial(req)
	if err != nil {
		_ = qconn.CloseWithError(0, "")
		if rsp != nil {
			msg := "server refused the request: " + rsp.Status
			if ps := rsp.Header.Get("Proxy-Status"); ps != "" {
				msg += " (Proxy-Status: " + ps + ")"
			}
			return nil, errors.New(msg)
		}
		return nil, fmt.Errorf("could not open the CONNECT-IP request: %w", err)
	}
	s := &session{conn: conn, qconn: qconn}
	if err := o.assign(ctx, s); err != nil {
		s.close()
		return nil, err
	}
	if !stopClose() {
		s.close()
		return nil, fmt.Errorf("could not open the CONNECT-IP request: %w", ctx.Err())
	}
	_, _ = fmt.Fprintf(log, "connected to %s over HTTP/3: assigned %s, source %s\n", o.endpoint, s.prefix, s.src)
	return s, nil
}

// assign waits for the server's IPv6 assignment and picks the source
// address: --src when set, which must be inside the assigned prefix, and
// otherwise the first address after the prefix's own.
func (o *options) assign(ctx context.Context, s *session) error {
	assigned, err := s.conn.ReceiveAddressAssignment(ctx)
	if err != nil {
		return fmt.Errorf("could not receive the address assignment: %w", err)
	}
	for _, a := range assigned {
		if a.IPPrefix.Addr().Is6() {
			s.prefix = a.IPPrefix.Masked()
			break
		}
	}
	if !s.prefix.IsValid() {
		return fmt.Errorf("server assigned no IPv6 prefix: %v", assigned)
	}
	if o.src == "" {
		s.src = s.prefix.Addr().Next()
		return nil
	}
	src, err := netip.ParseAddr(o.src)
	if err != nil {
		return fmt.Errorf("--src: %w", err)
	}
	if !s.prefix.Contains(src) {
		return fmt.Errorf("--src %s is outside the assigned prefix %s", src, s.prefix)
	}
	s.src = src
	return nil
}
