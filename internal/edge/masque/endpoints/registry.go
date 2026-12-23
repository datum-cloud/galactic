package endpoints

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/validation"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/masque/wake"
)

const CertificateRevisionAnnotation = "masque.galactic.datumapis.com/certificate-revision"

// MaxStaleness is how long a registration serves without a check that
// confirms it. Without watches that is the time since the last
// synchronization pass reached it. With watches, a pass confirms what it read
// for as long as every watch stays established, and a change the watches
// reported but no pass has confirmed is served for at most MaxStaleness. A
// watch that goes down stops confirmation at once.
const MaxStaleness = 10 * time.Second

// Liveness reports whether the watches that wake a registry's controller are
// established. Gen changes whenever one restarts from the current state.
type Liveness interface {
	Live() bool
	Gen() uint64
}

// SecretLiveness reports, per Secret name, whether the watch of that one
// Secret is established, and its run. An entry rests on the watch of the
// Secret its certificate came from as well as on the registry's watches.
type SecretLiveness interface {
	SecretLive(name string) bool
	SecretGen(name string) uint64
}

type entry struct {
	// secret is the Secret the certificate was read from, and sgen the run
	// of its watch the confirming pass began in.
	secret      string
	sgen        uint64
	ref         galacticv1alpha1.MASQUEEndpointReference
	spec        galacticv1alpha1.MASQUEEndpointSpec
	certificate *tls.Certificate
	expires     time.Time
	checked     time.Time
	// gen is the watches' run the confirming pass began in.
	gen      uint64
	ctx      context.Context
	cancel   context.CancelFunc
	requests sync.WaitGroup
}

type Registry struct {
	mutation          sync.Mutex
	mu                sync.Mutex
	entries           map[string]*entry
	now               func() time.Time
	legacyAuthority   string
	legacyHostname    string
	legacyCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)

	// watches, when set, replaces the time since a pass reached an entry as
	// the proof that the entry is current. Both are guarded by mu.
	watches Liveness
	secrets SecretLiveness
	// events are the times watches reported a change, oldest first, and
	// dropped is the latest one forgotten. An event older than MaxStaleness
	// is forgotten at the next one: every entry it left unconfirmed is
	// invalid by then, which dropped keeps true.
	events  []time.Time
	dropped time.Time
	// changed wakes RunExpiry when an entry may have become invalid sooner
	// than it was going to. onChange, when set, runs whenever RunExpiry
	// removes an entry, so what depends on the registry can look again.
	changed  *wake.Trigger
	onChange atomic.Pointer[func()]
}

// SetOnChange sets what runs whenever RunExpiry removes an entry. It may be
// called while RunExpiry runs.
func (registry *Registry) SetOnChange(f func()) { registry.onChange.Store(&f) }

func NewRegistry() *Registry {
	return &Registry{entries: map[string]*entry{}, now: time.Now, changed: wake.NewTrigger()}
}

// UseWatches makes liveness the proof that an entry is current, as the
// documentation of MaxStaleness describes. Call it before the registry
// serves.
func (registry *Registry) UseWatches(liveness Liveness) {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	registry.watches = liveness
}

// UseSecretWatches makes the watch of each entry's Secret part of the proof
// that the entry is current. Call it before the registry serves.
func (registry *Registry) UseSecretWatches(secrets SecretLiveness) {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	registry.secrets = secrets
}

// Noted records that a watch reported a change now. A registration that no
// pass confirms within MaxStaleness of the first change after its check
// stops being served, however many changes follow.
func (registry *Registry) Noted() {
	registry.mu.Lock()
	now := registry.now()
	keep := 0
	for keep < len(registry.events) && now.Sub(registry.events[keep]) >= MaxStaleness {
		registry.dropped = registry.events[keep]
		keep++
	}
	registry.events = append(registry.events[:0], registry.events[keep:]...)
	registry.events = append(registry.events, now)
	registry.mu.Unlock()
	registry.changed.Fire()
}

// Wake makes RunExpiry look at the entries again, as after a watch went
// down.
func (registry *Registry) Wake() { registry.changed.Fire() }

// Gen is the run of the watches a pass that starts now is in, or zero
// without watches.
func (registry *Registry) Gen() uint64 {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if registry.watches == nil {
		return 0
	}
	return registry.watches.Gen()
}

// confirmed reports whether a check that began at at, in the watches' run
// gen, still vouches for what it read. registry.mu must be held.
func (registry *Registry) confirmed(at time.Time, gen uint64) bool {
	now := registry.now()
	if registry.watches == nil {
		return now.Sub(at) < MaxStaleness
	}
	if !registry.watches.Live() || gen != registry.watches.Gen() {
		return false
	}
	pending := registry.pendingSince(at)
	return pending.IsZero() || now.Sub(pending) < MaxStaleness
}

// pendingSince is when the first change a watch reported after a check that
// began at at was reported: the change that check does not vouch for. It is
// the zero time when there is none. registry.mu must be held.
func (registry *Registry) pendingSince(at time.Time) time.Time {
	if at.Before(registry.dropped) {
		return registry.dropped
	}
	i := sort.Search(len(registry.events), func(i int) bool { return registry.events[i].After(at) })
	if i == len(registry.events) {
		return time.Time{}
	}
	return registry.events[i]
}

// NewRegistryWithLegacy also serves one legacy authority with the file
// certificate. serverName is the TLS name legacy clients send and the
// certificate must cover; when empty it is the authority's host, which then
// must be a DNS hostname. A separate serverName lets the authority be an IP
// address, which clients cannot send as SNI or match against a DNS-only
// certificate.
func NewRegistryWithLegacy(authority, serverName string,
	certificateSource func(*tls.ClientHelloInfo) (*tls.Certificate, error)) (*Registry, error) {
	host := authority
	if strings.Contains(authority, ":") {
		var port string
		var err error
		host, port, err = net.SplitHostPort(authority)
		if err != nil {
			return nil, errors.New("legacy authority must be a hostname or IPv4 address with optional port")
		}
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 1 || portNumber > 65535 {
			return nil, errors.New("invalid legacy authority port")
		}
	}
	canonical := func(name string) bool {
		return name == strings.ToLower(name) && len(validation.IsDNS1123Subdomain(name)) == 0 &&
			strings.Contains(name, ".") && net.ParseIP(name) == nil
	}
	hostname := serverName
	if hostname == "" {
		hostname = host
	} else if !canonical(host) && net.ParseIP(host).To4() == nil {
		return nil, errors.New("legacy authority must be a hostname or IPv4 address with optional port")
	}
	if !canonical(hostname) || certificateSource == nil {
		return nil, errors.New("legacy authority requires a canonical DNS server name and certificate source")
	}
	registry := NewRegistry()
	registry.legacyAuthority, registry.legacyHostname, registry.legacyCertificate = authority, hostname, certificateSource
	if _, err := registry.GetCertificate(&tls.ClientHelloInfo{ServerName: hostname}); err != nil {
		return nil, err
	}
	return registry, nil
}

func ValidateSpec(spec galacticv1alpha1.MASQUEEndpointSpec) error {
	if spec.Provider == "" || spec.Revision <= 0 || spec.CertificateRef.Name == "" {
		return errors.New("endpoint identity, certificate and positive revision are required")
	}
	if spec.Hostname != strings.ToLower(spec.Hostname) || len(validation.IsDNS1123Subdomain(spec.Hostname)) != 0 ||
		!strings.Contains(spec.Hostname, ".") {
		return errors.New("hostname must be a canonical lowercase DNS name")
	}
	digest, err := hex.DecodeString(spec.CertificateRef.Revision)
	if err != nil || len(digest) != sha256.Size ||
		strings.ToLower(spec.CertificateRef.Revision) != spec.CertificateRef.Revision {
		return errors.New("certificate revision must be lowercase SHA256 leaf DER hex")
	}
	return nil
}

func certificate(spec galacticv1alpha1.MASQUEEndpointSpec, secret *corev1.Secret,
	now time.Time) (*tls.Certificate, error) {
	if secret.Type != corev1.SecretTypeTLS ||
		secret.Annotations[CertificateRevisionAnnotation] != spec.CertificateRef.Revision {
		return nil, errors.New("TLS Secret revision does not match registration")
	}
	pair, err := tls.X509KeyPair(secret.Data[corev1.TLSCertKey], secret.Data[corev1.TLSPrivateKeyKey])
	if err != nil {
		return nil, errors.New("invalid TLS key pair")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, errors.New("invalid leaf certificate")
	}
	digest := sha256.Sum256(leaf.Raw)
	if hex.EncodeToString(digest[:]) != spec.CertificateRef.Revision || leaf.VerifyHostname(spec.Hostname) != nil ||
		now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, errors.New("certificate name, validity or content revision mismatch")
	}
	pair.Leaf = leaf
	return &pair, nil
}

func (registry *Registry) Apply(endpoint *galacticv1alpha1.MASQUEEndpoint, secret *corev1.Secret) error {
	return registry.ApplyAt(endpoint, secret, registry.now(), registry.Gen())
}

// ApplyAt is Apply for a check that began at at, in the watches' run gen:
// the registration is current only as far as that check can vouch for it.
func (registry *Registry) ApplyAt(endpoint *galacticv1alpha1.MASQUEEndpoint, secret *corev1.Secret,
	at time.Time, gen uint64) error {
	return registry.ApplyWith(endpoint, secret, at, gen, 0)
}

// ApplyWith is ApplyAt for a Secret whose watch was in run sgen when the
// check began.
func (registry *Registry) ApplyWith(endpoint *galacticv1alpha1.MASQUEEndpoint, secret *corev1.Secret,
	at time.Time, gen, sgen uint64) error {
	spec := endpoint.Spec
	if spec.Hostname == registry.legacyHostname {
		return errors.New("hostname is reserved for the configured legacy authority")
	}
	ref := galacticv1alpha1.MASQUEEndpointReference{Namespace: endpoint.Namespace, Name: endpoint.Name}
	if ref.Namespace == "" || ref.Name == "" {
		return errors.New("named endpoint is required")
	}
	if err := ValidateSpec(spec); err != nil {
		return err
	}
	if !spec.Enabled {
		registry.Remove(spec.Hostname)
		return nil
	}
	registry.mutation.Lock()
	defer registry.mutation.Unlock()
	pair, err := certificate(spec, secret, registry.now())
	if err != nil {
		return err
	}
	registry.mu.Lock()
	previous := registry.entries[spec.Hostname]
	if previous != nil && (!SameIdentity(previous.spec, spec) || spec.Revision < previous.spec.Revision ||
		spec.Revision == previous.spec.Revision && previous.spec != spec) {
		registry.mu.Unlock()
		return errors.New("obsolete or conflicting registration")
	}
	if previous != nil && previous.ref != ref {
		registry.mu.Unlock()
		return errors.New("hostname already registered")
	}
	if previous != nil && previous.spec == spec {
		previous.checked, previous.gen, previous.secret, previous.sgen = at, gen, secret.Name, sgen
		registry.mu.Unlock()
		registry.changed.Fire()
		return nil
	}
	if previous != nil {
		delete(registry.entries, spec.Hostname)
		previous.cancel()
	}
	registry.mu.Unlock()
	if previous != nil {
		previous.requests.Wait()
	}
	registry.mu.Lock()
	defer registry.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	registry.entries[spec.Hostname] = &entry{ref: ref, spec: spec, certificate: pair, expires: pair.Leaf.NotAfter,
		checked: at, gen: gen, secret: secret.Name, sgen: sgen, ctx: ctx, cancel: cancel}
	registry.changed.Fire()
	return nil
}

func (registry *Registry) removeAbsent(seen map[string]bool) {
	registry.mutation.Lock()
	defer registry.mutation.Unlock()
	registry.mu.Lock()
	var absent []string
	for hostname := range registry.entries {
		if !seen[hostname] {
			absent = append(absent, hostname)
		}
	}
	registry.mu.Unlock()
	for _, hostname := range absent {
		registry.remove(hostname)
	}
}

func (registry *Registry) Remove(hostname string) {
	registry.mutation.Lock()
	defer registry.mutation.Unlock()
	registry.remove(hostname)
}

func (registry *Registry) remove(targetHostname string) {
	registry.mu.Lock()
	var removed []*entry
	for hostname, current := range registry.entries {
		if current.spec.Hostname == targetHostname {
			delete(registry.entries, hostname)
			current.cancel()
			removed = append(removed, current)
		}
	}
	registry.mu.Unlock()
	for _, current := range removed {
		current.requests.Wait()
	}
}

func (registry *Registry) Current(hostname string) (galacticv1alpha1.MASQUEEndpointSpec, bool) {
	registry.mutation.Lock()
	defer registry.mutation.Unlock()
	registry.mu.Lock()
	defer registry.mu.Unlock()
	for _, current := range registry.entries {
		if current.spec.Hostname == hostname {
			return current.spec, true
		}
	}
	return galacticv1alpha1.MASQUEEndpointSpec{}, false
}

// valid reports whether current may serve now. registry.mu must be held.
func (registry *Registry) valid(current *entry) bool {
	return current != nil && registry.now().Before(current.expires) && registry.confirmed(current.checked, current.gen) &&
		registry.secretConfirmed(current)
}

// secretConfirmed reports whether the watch of current's Secret is
// established and unchanged since the check that confirmed current began.
// registry.mu must be held.
func (registry *Registry) secretConfirmed(current *entry) bool {
	if registry.secrets == nil || registry.watches == nil || current.secret == "" {
		return true
	}
	return registry.secrets.SecretLive(current.secret) && registry.secrets.SecretGen(current.secret) == current.sgen
}

// nextInvalid returns when the first entry that is valid now stops being, if
// nothing is reported before then: a certificate's expiry, or MaxStaleness
// after the last change the watches reported, for an entry no pass confirmed
// since. It is the zero time without entries or when an entry is invalid
// already. registry.mu must be held.
func (registry *Registry) nextInvalid() time.Time {
	var next time.Time
	soonest := func(at time.Time) {
		if next.IsZero() || at.Before(next) {
			next = at
		}
	}
	for _, current := range registry.entries {
		soonest(current.expires)
		if registry.watches == nil {
			soonest(current.checked.Add(MaxStaleness))
		} else if pending := registry.pendingSince(current.checked); !pending.IsZero() {
			soonest(pending.Add(MaxStaleness))
		}
	}
	return next
}

// servedSecrets returns the names of the Secrets the entries rest on.
func (registry *Registry) servedSecrets() []string {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	var names []string
	for _, current := range registry.entries {
		if current.secret != "" {
			names = append(names, current.secret)
		}
	}
	return names
}

func (registry *Registry) Applied(spec galacticv1alpha1.MASQUEEndpointSpec) bool {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	current := registry.entries[spec.Hostname]
	return registry.valid(current) && current.spec == spec
}

func (registry *Registry) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if registry.legacyCertificate != nil && hello.ServerName == registry.legacyHostname {
		pair, err := registry.legacyCertificate(hello)
		if err != nil {
			return nil, err
		}
		if pair == nil || len(pair.Certificate) == 0 {
			return nil, errors.New("legacy certificate unavailable")
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil || leaf.VerifyHostname(registry.legacyHostname) != nil ||
			registry.now().Before(leaf.NotBefore) || !registry.now().Before(leaf.NotAfter) {
			return nil, errors.New("legacy certificate name or validity mismatch")
		}
		return pair, nil
	}
	current := registry.entries[hello.ServerName]
	if !registry.valid(current) {
		return nil, errors.New("unknown or unavailable SNI")
	}
	return current.certificate, nil
}

func (registry *Registry) Resolve(request *http.Request) (context.Context, func(), error) {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if registry.legacyCertificate != nil && request.Host == registry.legacyAuthority && request.TLS != nil &&
		request.TLS.ServerName == registry.legacyHostname {
		return request.Context(), func() {}, nil
	}
	hostname := strings.TrimSuffix(request.Host, ":443")
	current := registry.entries[hostname]
	if !registry.valid(current) || request.TLS == nil || request.TLS.ServerName != hostname {
		return nil, nil, errors.New("authority or SNI mismatch")
	}
	ctx, cancel := context.WithCancel(connectip.WithEndpoint(request.Context(), current.ref))
	stop := context.AfterFunc(current.ctx, cancel)
	current.requests.Add(1)
	return ctx, func() { stop(); cancel(); current.requests.Done() }, nil
}

func (registry *Registry) Expire() { registry.expire() }

// expire removes the invalid entries and reports whether there were any.
func (registry *Registry) expire() bool {
	registry.mutation.Lock()
	defer registry.mutation.Unlock()
	registry.mu.Lock()
	var expired []string
	for _, current := range registry.entries {
		if !registry.valid(current) {
			expired = append(expired, current.spec.Hostname)
		}
	}
	registry.mu.Unlock()
	for _, hostname := range expired {
		registry.remove(hostname)
	}
	return len(expired) > 0
}

// RunExpiry removes the entries that stop being valid, and so ends their
// requests, until ctx ends. It wakes when an entry or a watch changes, and
// at the time the next entry stops being valid.
func (registry *Registry) RunExpiry(ctx context.Context) {
	for {
		if registry.expire() {
			if f := registry.onChange.Load(); f != nil && *f != nil {
				(*f)()
			}
		}
		registry.mu.Lock()
		next := registry.nextInvalid()
		registry.mu.Unlock()
		var deadline <-chan time.Time
		var timer *time.Timer
		if !next.IsZero() {
			timer = time.NewTimer(next.Sub(registry.now()))
			deadline = timer.C
		}
		select {
		case <-ctx.Done():
			return
		case <-registry.changed.C():
		case <-deadline:
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

func FenceName(hostname string) string {
	return fmt.Sprintf("masque-endpoint-%x", sha256.Sum256([]byte(hostname)))
}
