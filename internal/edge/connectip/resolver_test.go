package connectip

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	clientip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
)

type resolverBackend struct {
	PacketBackend
	grant *ResolverGrant
}

func TestServingResolverReceipt(t *testing.T) {
	for _, mode := range []string{"supported", "unsupported", "expired", "absent"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Unix(500, 0)
			until := metav1.NewTime(now.Add(time.Minute))
			host := "fd00:b::53/128"
			grant := NewResolverGrant(func() time.Time { return now })
			if mode == "expired" {
				until = metav1.NewTime(now)
			}
			if mode != "absent" {
				grant.Update(&galacticv1alpha1.MASQUEResolverRoute{Host: host, NotAfter: until}, []netip.Prefix{testRoute})
			}
			env := startServer(t, func(cfg *Config) {
				if mode != "unsupported" {
					cfg.Backend = resolverBackend{cfg.Backend, grant}
				}
			})
			transport := &clientip.Transport{TLSClientConfig: env.clientTLS(),
				QUICConfig: &quic.Config{EnableDatagrams: true,
					InitialPacketSize: DefaultInitialPacketSize}}
			conn, response, err := transport.Dial(env.newRequest(t, authHeaders(tokenAlice, vpcBlue)))
			stream := accepted(t, conn, response, err)
			if mode == "supported" {
				if response.Header.Get("Galactic-Resolver-Host") != host ||
					response.Header.Get("Galactic-Resolver-Not-After") != until.UTC().Format(time.RFC3339Nano) ||
					len(stream.routes) != 2 {
					t.Fatalf("receipt %v routes %v", response.Header, stream.routes)
				}
				target := netip.MustParsePrefix(host).Addr()
				if reply, err := conn.WritePacket(echoRequest(t, stream.address, target, 30, 128)); err != nil || reply != nil {
					t.Fatalf("resolver packet: %x, %v", reply, err)
				}
				if got := echoID(t, parseICMPv6(t, readPacket(t, conn))); got != 30 {
					t.Fatal(got)
				}
			} else if response.Header.Get("Galactic-Resolver-Host") != "" ||
				response.Header.Get("Galactic-Resolver-Not-After") != "" ||
				len(stream.routes) != 1 {
				t.Fatalf("unexpected receipt %v routes %v", response.Header, stream.routes)
			}
			ping(t, stream, 31, 128)
		})
	}
}

type resolverSession struct {
	BackendSession
	grant *ResolverGrant
}

func (backend resolverBackend) Open(ctx context.Context, info SessionInfo) (BackendSession, error) {
	inner, err := backend.PacketBackend.Open(ctx, info)
	if err != nil {
		return nil, err
	}
	return resolverSession{inner, backend.grant}, nil
}
func (session resolverSession) ResolverGrant() *ResolverGrant { return session.grant }

func TestOpenTunnelResolverDeadline(t *testing.T) {
	var clock atomic.Int64
	now := func() time.Time { return time.Unix(0, clock.Load()) }
	grant := NewResolverGrant(now)
	env := startServer(t, func(cfg *Config) { cfg.Backend = resolverBackend{cfg.Backend, grant} })
	stream, _ := env.openH2(t, env.dialH2(t), tokenAlice, vpcBlue)
	backend := env.backend.nextOpened(t)
	resolver := netip.MustParseAddr("fd00:b::53")
	probe := func(id int, allowed bool) {
		t.Helper()
		before := len(backend.packets())
		stream.sendDatagram(t, echoRequest(t, firstClient, resolver, id, 100))
		stream.sendDatagram(t, echoRequest(t, firstClient, testTarget, id+1, 100))
		if allowed && echoID(t, parseICMPv6(t, stream.readDatagram(t))) != id {
			t.Fatal("missing resolver reply", id)
		}
		if got := echoID(t, parseICMPv6(t, stream.readDatagram(t))); got != id+1 {
			t.Fatalf("baseline reply %d, want %d", got, id+1)
		}
		want := 1
		if allowed {
			want++
		}
		if got := len(backend.packets()) - before; got != want {
			t.Fatalf("backend received %d packets, want %d", got, want)
		}
	}
	baseline := []netip.Prefix{testRoute}
	proof := &galacticv1alpha1.MASQUEResolverRoute{Host: resolver.String() + "/128",
		NotAfter: metav1.NewTime(time.Unix(10, 0))}
	probe(10, false)
	grant.Update(proof, baseline)
	probe(20, true)
	clock.Store(proof.NotAfter.UnixNano() - 1)
	grant.Update(proof, baseline)
	probe(30, true)
	clock.Add(1)
	probe(40, false)
	backend.inject(echoRequest(t, resolver, firstClient, 42, 100))
	backend.inject(echoRequest(t, testTarget, firstClient, 43, 100))
	if got := echoID(t, parseICMPv6(t, stream.readDatagram(t))); got != 43 {
		t.Fatalf("expired resolver return passed: %d", got)
	}
	proof.NotAfter = metav1.NewTime(time.Unix(20, 0))
	grant.Update(proof, baseline)
	probe(50, true)
	grant.Update(nil, baseline)
	probe(60, false)
}
