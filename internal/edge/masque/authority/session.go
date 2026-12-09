// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	galacticv1alpha1 "go.datum.net/galactic/api/v1alpha1"
	"go.datum.net/galactic/internal/edge/admission"
	"go.datum.net/galactic/internal/edge/connectip"
	"go.datum.net/galactic/internal/edge/provider"
)

// The transports a session may report, as HeaderTransport carries them.
const (
	transportH3 = "h3"
	transportH2 = "h2"
)

type keySession = galacticv1alpha1.MASQUEAuthorizedKeySession

// sessionChange returns the session to write in place of the current one,
// which it may modify, or nil to remove it.
type sessionChange func(cur *keySession) *keySession

// keyNames maps namespace/UID of a MASQUEAuthorizedKey to its name, so a
// session write reads the key it names without listing the namespace. It is
// shared by the process's authorities, which are copied by value, and an
// entry is only a hint: key checks the UID it reads.
var keyNames sync.Map

// session is a key's session as a decision sees it: the EdgeInstance of the
// calling pod and, for an admission, the request's transport.
type session struct {
	instance, transport string
}

func sessionOf(ctx context.Context, id admission.Identity) session {
	return session{instance: provider.InstanceName(id.PodUID), transport: transportFrom(ctx)}
}

// startSession records that the key owner of a grant was just admitted by
// the calling pod. It replaces any earlier session, which the admission
// superseded.
func (a *Authority) startSession(ctx context.Context, owner string, s session) {
	now := metav1.NewTime(a.now().UTC().Truncate(time.Second))
	a.writeSession(ctx, owner, "start", func(*keySession) *keySession {
		return &keySession{Instance: s.instance, Transport: s.transport,
			Since: &now, LastHeartbeatTime: now}
	})
}

// heartbeat renews the session of owner after the calling pod renewed its
// grant. A session of another instance, or none, is replaced by one without
// a start or transport, which the renewal does not know.
func (a *Authority) heartbeat(ctx context.Context, owner string, s session) {
	now := metav1.NewTime(a.now().UTC().Truncate(time.Second))
	a.writeSession(ctx, owner, "heartbeat", func(cur *keySession) *keySession {
		if cur == nil || cur.Instance != s.instance {
			cur = &keySession{Instance: s.instance}
		}
		cur.LastHeartbeatTime = now
		return cur
	})
}

// endSession removes owner's session once the calling pod retired it, unless
// the session now belongs to another instance.
func (a *Authority) endSession(ctx context.Context, owner string, s session) {
	a.writeSession(ctx, owner, "end", func(cur *keySession) *keySession {
		if cur != nil && cur.Instance == s.instance {
			return nil
		}
		return cur
	})
}

// stale reports whether s's heartbeat is more than the session TTL before
// now.
func stale(s *keySession, now time.Time) bool {
	return s != nil && now.Sub(s.LastHeartbeatTime.Time) > galacticv1alpha1.MASQUEAuthorizedKeySessionTTL
}

// sweepSessions removes every session of the namespace's keys whose
// heartbeat is older than the session TTL. Removing a stale session is
// right whoever wrote it, so the keys of every endpoint are swept.
func (a *Authority) sweepSessions(ctx context.Context) error {
	var keys galacticv1alpha1.MASQUEAuthorizedKeyList
	if err := a.Client.List(ctx, &keys, client.InNamespace(a.Namespace)); err != nil {
		return fmt.Errorf("list authorized keys: %w", err)
	}
	now := a.now()
	var errs []error
	for i := range keys.Items {
		key := &keys.Items[i]
		keyNames.Store(a.Namespace+"/"+string(key.UID), key.Name)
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

// writeSession sets owner's session to what change returns for the current
// one. owner is empty for a credential-bound grant, which has no key. The
// session is status only: a failure to write it is logged and never fails
// the decision that wrote it.
func (a *Authority) writeSession(ctx context.Context, owner, op string,
	change sessionChange) {
	if owner == "" {
		return
	}
	key, err := a.key(ctx, owner)
	if err == nil && key != nil {
		err = a.patchSession(ctx, key, change)
	}
	if err != nil {
		a.log().Warn("could not write an authorized key's session", "owner", owner, "op", op, "error", err)
	}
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
	if name, ok := keyNames.Load(a.Namespace + "/" + owner); ok {
		var key galacticv1alpha1.MASQUEAuthorizedKey
		err := a.Client.Get(ctx, client.ObjectKey{Namespace: a.Namespace, Name: name.(string)}, &key)
		switch {
		case err == nil && string(key.UID) == owner:
			return &key, nil
		case err != nil && !apierrors.IsNotFound(err):
			return nil, err
		}
		keyNames.Delete(a.Namespace + "/" + owner)
	}
	var keys galacticv1alpha1.MASQUEAuthorizedKeyList
	if err := a.Client.List(ctx, &keys, client.InNamespace(a.Namespace)); err != nil {
		return nil, err
	}
	var found *galacticv1alpha1.MASQUEAuthorizedKey
	for i := range keys.Items {
		keyNames.Store(a.Namespace+"/"+string(keys.Items[i].UID), keys.Items[i].Name)
		if string(keys.Items[i].UID) == owner {
			found = &keys.Items[i]
		}
	}
	return found, nil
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
