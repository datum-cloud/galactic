//go:build linux

package masque

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/masque/endpoints"
)

func listenerEndpoint(t *testing.T, name string, expires time.Time) (*galacticv1alpha1.MASQUEEndpoint, *corev1.Secret) {
	t.Helper()
	hostname := name + ".connect.example"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(expires.UnixNano()), DNSNames: []string{hostname},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: expires, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	encodedKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	revision := hex.EncodeToString(digest[:])
	endpoint := &galacticv1alpha1.MASQUEEndpoint{ObjectMeta: metav1.ObjectMeta{
		Name: name, Namespace: testNS, UID: types.UID("endpoint-" + name)},
		Spec: galacticv1alpha1.MASQUEEndpointSpec{Hostname: hostname, Provider: coreProvider,
			Revision: 1, Enabled: true, CertificateRef: galacticv1alpha1.MASQUEEndpointCertificateReference{
				Name: name + "-tls", Revision: revision}}}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: endpoint.Spec.CertificateRef.Name, Namespace: testNS,
		Annotations: map[string]string{endpoints.CertificateRevisionAnnotation: revision}}, Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{corev1.TLSCertKey: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encodedKey})}}
	return endpoint, secret
}

func listenerHTTPS(t *testing.T, bound binding, endpoint *galacticv1alpha1.MASQUEEndpoint,
	secret *corev1.Secret, protocol string,
) error {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(secret.Data[corev1.TLSCertKey])
	tlsConfig := &tls.Config{RootCAs: roots, ServerName: endpoint.Spec.Hostname, MinVersion: tls.VersionTLS13}
	var transport http.RoundTripper
	if protocol == "h3" {
		http3Transport := &http3.Transport{TLSClientConfig: tlsConfig,
			Dial: func(ctx context.Context, _ string, config *tls.Config, quicConfig *quic.Config) (*quic.Conn, error) {
				return quic.DialAddr(ctx, bound.pc.LocalAddr().String(), config, quicConfig)
			}}
		defer func() { _ = http3Transport.Close() }()
		transport = http3Transport
	} else {
		http2Transport := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: tlsConfig,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", bound.ln.Addr().String())
			}}
		defer http2Transport.CloseIdleConnections()
		transport = http2Transport
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+endpoint.Spec.Hostname+"/", nil)
	if err != nil {
		return err
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	wantMajor := 2
	if protocol == "h3" {
		wantMajor = 3
	}
	if response.ProtoMajor != wantMajor || response.TLS == nil || len(response.TLS.PeerCertificates) == 0 {
		return fmt.Errorf("wrong transport or missing certificate: %s", response.Proto)
	}
	digest := sha256.Sum256(response.TLS.PeerCertificates[0].Raw)
	if hex.EncodeToString(digest[:]) != endpoint.Spec.CertificateRef.Revision {
		return errors.New("served the wrong certificate revision")
	}
	return nil
}

func TestManagedPublicListenerTransports(t *testing.T) {
	if !connectip.ExtendedConnectEnabled() {
		t.Skip("HTTP/2 Extended CONNECT is unavailable in this process")
	}
	for _, address := range []string{loopback4, loopback6} {
		t.Run(address, func(t *testing.T) { testManagedPublicListener(t, address) })
	}
}

func testManagedPublicListener(t *testing.T, address string) {
	t.Helper()
	lh := newListenerHarness(t)
	first, firstSecret := listenerEndpoint(t, "first", time.Now().Add(2*time.Hour))
	second, secondSecret := listenerEndpoint(t, "second", time.Now().Add(time.Hour))
	legacy, legacySecret := listenerEndpoint(t, "legacy", time.Now().Add(time.Hour))
	legacyPair, err := tls.X509KeyPair(legacySecret.Data[corev1.TLSCertKey], legacySecret.Data[corev1.TLSPrivateKeyKey])
	if err != nil {
		t.Fatal(err)
	}
	registry, err := endpoints.NewRegistryWithLegacy(legacy.Spec.Hostname, "",
		func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &legacyPair, nil })
	if err != nil {
		t.Fatal(err)
	}
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		galacticv1alpha1.AddToScheme, corev1.AddToScheme, coordinationv1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	instance := lh.a.inst.DeepCopy()
	lease := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: instance.Name,
		UID: "lease", OwnerReferences: []metav1.OwnerReference{{APIVersion: galacticv1alpha1.GroupVersion.String(),
			Kind: "EdgeInstance", Name: instance.Name, UID: instance.UID, Controller: ptr.To(true)}}},
		Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To("holder"),
			AcquireTime: ptr.To(metav1.NewMicroTime(time.Now().Add(-time.Minute)))}}
	cell := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&galacticv1alpha1.MASQUEEndpoint{}).
		WithObjects(first, firstSecret, second, secondSecret, instance, lease).Build()
	controller := &endpoints.Controller{Client: cell, Registry: registry, Namespace: testNS,
		Provider: coreProvider, PodUID: testPod, Ready: func() bool { return lh.a.Ready() && lh.l.Serving() }}
	lh.l.cfg.Prepare, lh.l.cfg.Invalidate = controller.Prepare, controller.Invalidate
	server, err := connectip.NewServer(connectip.Config{ResolveEndpoint: registry.Resolve,
		TLSConfig: &tls.Config{GetCertificate: registry.GetCertificate, MinVersion: tls.VersionTLS13,
			SessionTicketsDisabled: true}, Admission: lh.a, Backend: lh.a})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	lh.l.cfg.Server = server
	lh.l.cfg.Listen = func(ctx context.Context, vrf string, addr netip.Addr, udp, tcp uint16,
	) (net.PacketConn, net.Listener, error) {
		packet, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp", address)
		if err != nil {
			return nil, nil, err
		}
		stream, err := (&net.ListenConfig{}).Listen(ctx, "tcp", address)
		if err != nil {
			_ = packet.Close()
			return nil, nil, err
		}
		lh.bmu.Lock()
		lh.bindings = append(lh.bindings, binding{vrf: vrf, addr: addr, udp: udp, tcp: tcp, pc: packet, ln: stream})
		lh.bmu.Unlock()
		return packet, stream, nil
	}
	synchronize := func() {
		t.Helper()
		fences := endpoints.FenceController{Client: cell, Namespace: testNS, Provider: coreProvider}
		if err := fences.Sync(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := controller.Sync(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	check := func(endpoint *galacticv1alpha1.MASQUEEndpoint, secret *corev1.Secret, enabled bool) {
		t.Helper()
		bindings := lh.binds()
		for _, protocol := range []string{"h3", "h2"} {
			err := listenerHTTPS(t, bindings[len(bindings)-1], endpoint, secret, protocol)
			if (err == nil) != enabled {
				t.Fatalf("%s %s enabled=%v: %v", protocol, endpoint.Name, enabled, err)
			}
		}
	}
	synchronize()
	lh.settle("EndpointsNotReady")
	synchronize()
	lh.settle("Serving")
	check(first, firstSecret, true)
	check(second, secondSecret, true)
	check(legacy, legacySecret, true)
	rotated, rotatedSecret := listenerEndpoint(t, "first", time.Now().Add(30*time.Minute))
	if err := cell.Get(t.Context(), client.ObjectKeyFromObject(first), first); err != nil {
		t.Fatal(err)
	}
	first.Spec.CertificateRef, first.Spec.Revision = rotated.Spec.CertificateRef, first.Spec.Revision+1
	if err := cell.Update(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	if err := cell.Get(t.Context(), client.ObjectKeyFromObject(firstSecret), firstSecret); err != nil {
		t.Fatal(err)
	}
	firstSecret.Data, firstSecret.Annotations = rotatedSecret.Data, rotatedSecret.Annotations
	if err := cell.Update(t.Context(), firstSecret); err != nil {
		t.Fatal(err)
	}
	lh.settle("EndpointsNotReady")
	synchronize()
	lh.settle("Serving")
	// A new registration waiting for the next synchronization leaves the
	// listener Ready for the endpoints it serves.
	added, addedSecret := listenerEndpoint(t, "added", time.Now().Add(time.Hour))
	for _, object := range []client.Object{addedSecret, added} {
		if err := cell.Create(t.Context(), object); err != nil {
			t.Fatal(err)
		}
	}
	lh.settle("Serving")
	check(second, secondSecret, true)
	check(added, addedSecret, false)
	synchronize()
	att := lh.settle("Serving")
	check(first, firstSecret, true)
	check(added, addedSecret, true)
	meta.SetStatusCondition(&att.Status.Conditions, metav1.Condition{Type: galacticv1alpha1.EdgeAttachmentDraining,
		Status: metav1.ConditionTrue, Reason: listenerDrainingReason})
	if err := lh.c.Status().Update(t.Context(), att); err != nil {
		t.Fatal(err)
	}
	if err := cell.Get(t.Context(), client.ObjectKeyFromObject(first), first); err != nil {
		t.Fatal(err)
	}
	first.Spec.Enabled, first.Spec.Revision = false, first.Spec.Revision+1
	if err := cell.Update(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	synchronize()
	_ = lh.l.reconcile(t.Context())
	check(first, firstSecret, false)
	check(second, secondSecret, true)
	check(legacy, legacySecret, true)
	held := lh.a.lease.Load()
	lh.a.setLease(nil)
	synchronize()
	lh.settle("AwaitingLease")
	lh.a.setLease(held)
	if err := lh.c.Delete(t.Context(), lh.svc); err != nil {
		t.Fatal(err)
	}
	lh.createService()
	lh.settle("EndpointsNotReady")
	synchronize()
	lh.settle("Serving")
	check(first, firstSecret, false)
	check(second, secondSecret, true)
	check(legacy, legacySecret, true)
	lh.l.Stop(t.Context())
	if err := controller.Prepare(t.Context()); err == nil {
		t.Fatal("stopped listener retained prepared endpoint state")
	}
}
