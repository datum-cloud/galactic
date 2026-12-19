// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"

	"go.datum.net/galactic/internal/edge/connectip"
)

const (
	testCredential = "test-grant"
	testVPC        = "blue"
	testEchoPort   = 7
)

var (
	testPrefix = netip.MustParsePrefix("fd00:a::1:0:0/96")
	testRoute  = netip.MustParsePrefix("fd00:a::/64")
	testTarget = netip.MustParseAddr("fd00:a::1")
)

// TestTemplatePath checks that the client expands the URI template path the
// server serves.
func TestTemplatePath(t *testing.T) {
	if templatePath != connectip.TemplatePath {
		t.Fatalf("templatePath = %q, want the server's %q", templatePath, connectip.TemplatePath)
	}
}

// TestPing pings an address in the VPC through the production CONNECT-IP
// server and expects replies. HTTP datagrams are unreliable, so it allows
// one of the five to be lost.
func TestPing(t *testing.T) {
	env := startServer(t)
	out, errOut, err := env.run(t, nil, "ping", testTarget.String(), "--count", "5", "--interval", "50ms",
		"--wait", "5s", "--id", "9")
	if err != nil {
		t.Fatalf("ping: %v\nstdout:\n%s\nstderr:\n%s", err, out, errOut)
	}
	if !strings.Contains(errOut, "assigned "+testPrefix.String()) {
		t.Errorf("stderr %q does not report the assignment of %s", errOut, testPrefix)
	}
	var sent, received int
	for line := range strings.Lines(out) {
		if _, err := fmt.Sscanf(line, "%d sent, %d received", &sent, &received); err == nil {
			break
		}
	}
	if sent != 5 || received < 4 {
		t.Errorf("stdout %q: %d replies to %d requests, want at least 4 to 5", out, received, sent)
	}
	if got := strings.Count(out, "bytes from "+testTarget.String()+": icmp_seq="); got != received {
		t.Errorf("stdout %q: %d reply lines from %s, want %d", out, got, testTarget, received)
	}
}

// TestTCP opens a TCP connection to an echo service in the VPC through the
// production CONNECT-IP server and expects its input back.
func TestTCP(t *testing.T) {
	env := startServer(t)
	msg := strings.Repeat("through CONNECT-IP\n", 200)
	dst := netip.AddrPortFrom(testTarget, testEchoPort).String()
	out, errOut, err := env.run(t, strings.NewReader(msg), "tcp", dst)
	if err != nil {
		t.Fatalf("tcp: %v\nstderr:\n%s", err, errOut)
	}
	if out != msg {
		t.Errorf("echo returned %d bytes, want the %d sent", len(out), len(msg))
	}
	if !strings.Contains(errOut, "TCP connected to "+dst) {
		t.Errorf("stderr %q does not report the connection", errOut)
	}
}

// TestRefused checks that a credential the server refuses fails with the
// response status.
func TestRefused(t *testing.T) {
	env := startServer(t)
	env.credential = writeFile(t, "wrong-credential\n")
	_, _, err := env.run(t, nil, "ping", testTarget.String(), "--count", "1")
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("ping with a wrong credential: error %v, want status 401", err)
	}
}

func TestReadCredential(t *testing.T) {
	tests := []struct {
		name      string
		content   string
		want      string
		wantError bool
	}{
		{"Grant", "grant-value\n", "grant-value", false},
		{"KeyToken", "  dck1.payload.signature \n", "dck1.payload.signature", false},
		{"Empty", " \n", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readCredential(writeFile(t, tt.content))
			if (err != nil) != tt.wantError {
				t.Fatalf("readCredential error = %v, wantError = %v", err, tt.wantError)
			}
			if got != tt.want {
				t.Errorf("readCredential = %q, want %q", got, tt.want)
			}
		})
	}
	if _, err := readCredential(""); err == nil {
		t.Error("readCredential accepted no file")
	}
}

type testEnv struct {
	server     string
	endpoint   string
	caFile     string
	credential string
}

// run runs the command with args after the connection flags and returns
// what it printed to stdout and stderr.
func (e *testEnv) run(t *testing.T, in io.Reader, args ...string) (string, string, error) {
	t.Helper()
	cmd := newRootCommand()
	var out, errOut bytes.Buffer
	if in == nil {
		in = strings.NewReader("")
	}
	cmd.SetIn(in)
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(append([]string{"--endpoint", e.endpoint, "--server", e.server, "--ca", e.caFile,
		"--credential-file", e.credential, "--vpc", testVPC}, args...))
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	err := cmd.ExecuteContext(ctx)
	return out.String(), errOut.String(), err
}

// startServer runs a connectip.Server over HTTP/3 on loopback, admitting
// testCredential to testVPC with testPrefix. Its backend is a netstack that
// owns testTarget, answers ICMPv6 echo and echoes TCP on testEchoPort.
func startServer(t *testing.T) *testEnv {
	t.Helper()
	pconn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	backend := newVPCBackend(t)
	cert, caFile := selfSignedCert(t)
	endpoint := net.JoinHostPort("localhost", strconv.Itoa(pconn.LocalAddr().(*net.UDPAddr).Port))
	srv, err := connectip.NewServer(connectip.Config{
		Authority: endpoint,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		Admission: &testAdmission{},
		Backend:   backend,
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = srv.Serve(pconn)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		<-served
		_ = pconn.Close()
	})
	return &testEnv{
		server: pconn.LocalAddr().String(), endpoint: endpoint, caFile: caFile,
		credential: writeFile(t, testCredential+"\n"),
	}
}

func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// selfSignedCert returns a certificate for localhost and the path of a PEM
// file holding it as the CA.
func selfSignedCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	caFile := writeFile(t, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, caFile
}

// testAdmission admits testCredential to testVPC with testPrefix.
type testAdmission struct {
	mu   sync.Mutex
	next uint64
}

func (a *testAdmission) Admit(_ context.Context, credential, vpc string) (connectip.Lease, error) {
	if credential != testCredential {
		return nil, connectip.ErrUnauthenticated
	}
	if vpc != testVPC {
		return nil, connectip.ErrForbidden
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.next++
	return &testLease{done: make(chan struct{}), info: connectip.SessionInfo{
		ID: a.next, Principal: "client", VPC: vpc, Prefix: testPrefix,
		Connector: "connector", Attachment: "attachment", Claim: fmt.Sprintf("claim-%d", a.next), Epoch: 1,
	}}, nil
}

type testLease struct {
	info connectip.SessionInfo
	done chan struct{}
	once sync.Once
}

func (l *testLease) Info() connectip.SessionInfo { return l.info }
func (*testLease) Routes() []netip.Prefix        { return []netip.Prefix{testRoute} }
func (l *testLease) Done() <-chan struct{}       { return l.done }
func (l *testLease) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

// vpcBackend stands in for the VPC: one netstack every session shares.
type vpcBackend struct {
	ns *netstack
}

func newVPCBackend(t *testing.T) *vpcBackend {
	t.Helper()
	ns, err := newNetstack(testTarget, 1280)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := gonet.ListenTCP(ns.stack, tcpip.FullAddress{
		NIC: nicID, Addr: tcpip.AddrFrom16(testTarget.As16()), Port: testEchoPort,
	}, ipv6.ProtocolNumber)
	if err != nil {
		ns.close()
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			})
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		ns.close()
		wg.Wait()
	})
	return &vpcBackend{ns: ns}
}

func (b *vpcBackend) Open(context.Context, connectip.SessionInfo) (connectip.BackendSession, error) {
	ctx, cancel := context.WithCancel(context.Background())
	return &vpcSession{ns: b.ns, ctx: ctx, cancel: cancel}, nil
}

type vpcSession struct {
	ns     *netstack
	ctx    context.Context
	cancel context.CancelFunc
}

func (s *vpcSession) WritePacket(pkt []byte) error {
	if s.ctx.Err() != nil {
		return net.ErrClosed
	}
	s.ns.inject(pkt)
	return nil
}

func (s *vpcSession) ReadPacket(ctx context.Context, buf []byte) (int, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	pkt := s.ns.read(ctx)
	if pkt == nil {
		return 0, net.ErrClosed
	}
	return copy(buf, pkt), nil
}

func (s *vpcSession) Close() error {
	s.cancel()
	return nil
}
