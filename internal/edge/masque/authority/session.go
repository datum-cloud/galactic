// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"golang.org/x/time/rate"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/admission"
	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/masque/wake"
	"go.datum.net/galactic/internal/edge/provider"
)

// The transports a session may report, as HeaderTransport carries them.
const (
	transportH3 = "h3"
	transportH2 = "h2"
)

const (
	// sessionHeartbeatWrite is the least age of a written heartbeat before
	// a renewal rewrites it. MASQUEAuthorizedKeySessionTTL spans three of
	// them.
	sessionHeartbeatWrite = 30 * time.Second
	// sessionWriteRate and sessionWriteBurst bound the session writes per
	// second, whatever the number of sessions.
	sessionWriteRate  = 20
	sessionWriteBurst = 50
)

type keySession = galacticv1alpha1.MASQUEAuthorizedKeySession

// sessionChange returns the session to write in place of the current one,
// which it may modify, or nil to remove it.
type sessionChange func(cur *keySession) *keySession

// session is a key's session as a decision sees it: the EdgeInstance of the
// calling pod and the request's transport.
type session struct {
	instance, transport string
}

func sessionOf(ctx context.Context, id admission.Identity) session {
	return session{instance: provider.InstanceName(id.PodUID), transport: transportFrom(ctx)}
}

// sessionEntry is the session the decisions recorded for one key, which
// RunSessions has yet to write or keeps renewing.
type sessionEntry struct {
	// want is the session to write, or nil once instance ended retired
	// it.
	want  *keySession
	ended string
	// urgent marks a change other than a heartbeat, written on the next
	// pass. seq counts those changes, so a write that raced one leaves it
	// urgent.
	urgent bool
	seq    uint64
	// written is the heartbeat last written.
	written time.Time
}

// due reports whether e is written on a pass at now.
func (e *sessionEntry) due() bool {
	return e.urgent || (e.want != nil && e.want.LastHeartbeatTime.Sub(e.written) >= sessionHeartbeatWrite)
}

// change merges e into the stored session. A session of the same instance
// keeps the start and transport the store holds when e does not know them.
func (e *sessionEntry) change(cur *keySession) *keySession {
	if e.want == nil {
		if cur != nil && cur.Instance == e.ended {
			return nil
		}
		return cur
	}
	next := e.want.DeepCopy()
	if cur != nil && cur.Instance == next.Instance {
		if next.Since == nil {
			next.Since = cur.Since
		}
		if next.Transport == "" {
			next.Transport = cur.Transport
		}
	}
	return next
}

// sessionTable holds the sessions the decisions recorded, by owner UID, and
// the names of the keys they belong to, by namespace/UID. The decisions
// write only here: RunSessions writes the statuses.
type sessionTable struct {
	mu      sync.Mutex
	entries map[string]*sessionEntry
	names   map[string]string
	limiter *rate.Limiter
	// due wakes RunSessions when an entry becomes due to be written.
	due *wake.Trigger
}

// sessionTablesMu guards setting Authority.sessions.
var sessionTablesMu sync.Mutex

func (a *Authority) sessionTable() *sessionTable {
	sessionTablesMu.Lock()
	defer sessionTablesMu.Unlock()
	if a.sessions == nil {
		a.sessions = &sessionTable{entries: map[string]*sessionEntry{}, names: map[string]string{},
			limiter: rate.NewLimiter(sessionWriteRate, sessionWriteBurst), due: wake.NewTrigger()}
	}
	return a.sessions
}

// record applies update to owner's entry, creating it, unless owner is
// empty: a credential-bound grant has no key.
func (a *Authority) record(owner string, update func(e *sessionEntry)) {
	if owner == "" {
		return
	}
	t := a.sessionTable()
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.entries[owner]
	if e == nil {
		e = &sessionEntry{}
		t.entries[owner] = e
	}
	update(e)
	if e.due() {
		t.due.Fire()
	}
}

func (a *Authority) heartbeatNow() metav1.Time {
	return metav1.NewTime(a.now().UTC().Truncate(time.Second))
}

// startSession records that the key owner of a grant was just admitted by
// the calling pod. It replaces any earlier session, which the admission
// superseded.
func (a *Authority) startSession(owner string, s session) {
	now := a.heartbeatNow()
	a.record(owner, func(e *sessionEntry) {
		e.want = &keySession{Instance: s.instance, Transport: s.transport, Since: &now, LastHeartbeatTime: now}
		e.urgent, e.seq = true, e.seq+1
	})
}

// heartbeat renews the session of owner after the calling pod renewed its
// grant. A session of another instance, or none, is replaced by one with
// the renewal's transport and no start, which the renewal does not know.
// Only a replacement is urgent: a renewed heartbeat is written once the
// written one is sessionHeartbeatWrite old.
func (a *Authority) heartbeat(owner string, s session) {
	now := a.heartbeatNow()
	a.record(owner, func(e *sessionEntry) {
		if e.want == nil || e.want.Instance != s.instance {
			e.want = &keySession{Instance: s.instance, Transport: s.transport}
			e.urgent, e.seq = true, e.seq+1
		} else if e.want.Transport == "" && s.transport != "" {
			e.want.Transport = s.transport
			e.urgent, e.seq = true, e.seq+1
		}
		e.want.LastHeartbeatTime = now
	})
}

// endSession removes owner's session once the calling pod retired it, unless
// the session now belongs to another instance.
func (a *Authority) endSession(owner string, s session) {
	a.record(owner, func(e *sessionEntry) {
		if e.want != nil && e.want.Instance != s.instance {
			return
		}
		e.want, e.ended = nil, s.instance
		e.urgent, e.seq = true, e.seq+1
	})
}

// RunSessions writes the recorded sessions when one becomes due, until ctx
// ends. A pass that could not write every due session is retried after a
// backoff. A session is due when a decision changed it, or when its renewed
// heartbeat is sessionHeartbeatWrite past the written one, which the renewal
// that makes it so reports; nothing polls for either.
func (a *Authority) RunSessions(ctx context.Context) {
	(&wake.Loop{Trigger: a.sessionTable().due, Pass: func(ctx context.Context) error {
		if !a.flushSessions(ctx) && ctx.Err() == nil {
			return errSessionsPending
		}
		return nil
	}}).Run(ctx)
}

// errSessionsPending asks RunSessions to try again after a backoff.
var errSessionsPending = errors.New("sessions remain to be written")

// pendingSession is a due entry as a pass writes it.
type pendingSession struct {
	owner string
	entry sessionEntry
}

// flushSessions writes every due session once, paced by the table's
// limiter: urgent changes first, then the oldest written heartbeat. It
// stops when ctx ends or the limiter cannot admit a write before ctx's
// deadline. A failed write is logged and stays due. It reports whether every
// due session was written.
func (a *Authority) flushSessions(ctx context.Context) bool {
	complete := true
	t := a.sessionTable()
	t.mu.Lock()
	var due []pendingSession
	for owner, e := range t.entries {
		if e.due() {
			// The decisions change e.want under t.mu while the write
			// reads this copy without it.
			c := *e
			c.want = e.want.DeepCopy()
			due = append(due, pendingSession{owner: owner, entry: c})
		}
	}
	t.mu.Unlock()
	slices.SortFunc(due, func(x, y pendingSession) int {
		if x.entry.urgent != y.entry.urgent {
			if x.entry.urgent {
				return -1
			}
			return 1
		}
		return cmp.Or(x.entry.written.Compare(y.entry.written), cmp.Compare(x.owner, y.owner))
	})
	for _, p := range due {
		if err := t.limiter.Wait(ctx); err != nil {
			return false
		}
		key, err := a.key(ctx, p.owner)
		if err == nil && key != nil {
			err = a.patchSession(ctx, key, p.entry.change)
		}
		if err != nil {
			a.log().Warn("could not write an authorized key's session", "owner", p.owner, "error", err)
			complete = false
			continue
		}
		t.mu.Lock()
		e := t.entries[p.owner]
		switch {
		case e == nil:
		case key == nil:
			// The key is gone, and with it the session.
			delete(t.entries, p.owner)
		case e.seq == p.entry.seq:
			e.urgent = false
			if e.want == nil {
				delete(t.entries, p.owner)
			}
			fallthrough
		default:
			if p.entry.want != nil {
				e.written = p.entry.want.LastHeartbeatTime.Time
			}
		}
		t.mu.Unlock()
	}
	return complete
}

// stale reports whether s's heartbeat is more than the session TTL before
// now.
func stale(s *keySession, now time.Time) bool {
	return s != nil && now.Sub(s.LastHeartbeatTime.Time) > galacticv1alpha1.MASQUEAuthorizedKeySessionTTL
}

// sweepSessions removes every session of the namespace's keys whose
// heartbeat is older than the session TTL. Removing a stale session is
// right whoever wrote it, so the keys of every endpoint are swept. It also
// forgets the recorded sessions whose heartbeat is stale and the names of
// keys that are gone.
func (a *Authority) sweepSessions(ctx context.Context) error {
	var keys galacticv1alpha1.MASQUEAuthorizedKeyList
	if err := a.Client.List(ctx, &keys, client.InNamespace(a.Namespace)); err != nil {
		return fmt.Errorf("list authorized keys: %w", err)
	}
	now := a.now()
	a.rememberKeys(keys.Items)
	t := a.sessionTable()
	t.mu.Lock()
	for owner, e := range t.entries {
		if e.want != nil && !e.urgent && stale(e.want, now) {
			delete(t.entries, owner)
		}
	}
	t.mu.Unlock()
	var errs []error
	for i := range keys.Items {
		key := &keys.Items[i]
		if !stale(key.Status.Session, now) {
			continue
		}
		err := a.patchSession(ctx, key,
			func(cur *keySession) *keySession {
				if stale(cur, now) {
					return nil
				}
				return cur
			})
		if err != nil {
			errs = append(errs, fmt.Errorf("clear the session of authorized key %s: %w", key.Name, err))
		}
	}
	return errors.Join(errs...)
}

// rememberKeys replaces the remembered key names with those of keys, the
// namespace's full list.
func (a *Authority) rememberKeys(keys []galacticv1alpha1.MASQUEAuthorizedKey) {
	names := make(map[string]string, len(keys))
	for i := range keys {
		names[string(keys[i].UID)] = keys[i].Name
	}
	t := a.sessionTable()
	t.mu.Lock()
	t.names = names
	t.mu.Unlock()
}

// patchSession writes change's session into key's status with a merge patch
// that holds only status.session and key's resourceVersion. The patch never
// touches the authority's other status fields, and the resourceVersion
// makes it fail rather than overwrite a write it did not see; it is then
// retried from a fresh read.
func (a *Authority) patchSession(ctx context.Context, key *galacticv1alpha1.MASQUEAuthorizedKey,
	change sessionChange) error {
	uid := key.UID
	for range conflictRetries {
		next := change(key.Status.Session.DeepCopy())
		if equality.Semantic.DeepEqual(next, key.Status.Session) {
			return nil
		}
		base := key.DeepCopy()
		key.Status.Session = next
		err := a.Client.Status().Patch(ctx, key, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}))
		if !apierrors.IsConflict(err) {
			return err
		}
		if err := a.Client.Get(ctx, client.ObjectKeyFromObject(key), key); err != nil {
			return client.IgnoreNotFound(err)
		}
		if key.UID != uid {
			return nil
		}
	}
	return fmt.Errorf("authorized key %s kept changing", key.Name)
}

// key returns the MASQUEAuthorizedKey of the namespace whose UID is owner,
// or nil when there is none. A key's name never changes, so names are
// remembered by UID and the namespace is listed only for an unknown UID.
func (a *Authority) key(ctx context.Context, owner string) (*galacticv1alpha1.MASQUEAuthorizedKey, error) {
	t := a.sessionTable()
	t.mu.Lock()
	name, ok := t.names[owner]
	t.mu.Unlock()
	if ok {
		var key galacticv1alpha1.MASQUEAuthorizedKey
		err := a.Client.Get(ctx, client.ObjectKey{Namespace: a.Namespace, Name: name}, &key)
		switch {
		case err == nil && string(key.UID) == owner:
			return &key, nil
		case err != nil && !apierrors.IsNotFound(err):
			return nil, err
		}
	}
	var keys galacticv1alpha1.MASQUEAuthorizedKeyList
	if err := a.Client.List(ctx, &keys, client.InNamespace(a.Namespace)); err != nil {
		return nil, err
	}
	a.rememberKeys(keys.Items)
	for i := range keys.Items {
		if string(keys.Items[i].UID) == owner {
			return &keys.Items[i], nil
		}
	}
	return nil, nil
}

// transportFrom returns the transport the provider reported for the call in
// ctx, or "" for none or one the API does not accept.
func transportFrom(ctx context.Context) string {
	switch t := connectip.TransportFromContext(ctx); t {
	case transportH3, transportH2:
		return t
	}
	return ""
}
