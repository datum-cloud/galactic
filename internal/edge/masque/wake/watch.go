// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package wake

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Watch is one watch of a kind of object. It does not keep the objects: it
// reports that something changed, and the pass it wakes reads what it needs
// from the API.
type Watch struct {
	// List is an empty list of the watched kind.
	List client.ObjectList
	// Options select the objects: a namespace, labels or fields.
	Options []client.ListOption
	// IgnoreStatus skips an update that changes nothing but the object's
	// status. It is for kinds with a status subresource, whose status the
	// watching component writes itself.
	IgnoreStatus bool
	// Match, when set, skips the events of objects it rejects.
	Match func(client.Object) bool

	live atomic.Bool
	// gen counts the times the watch started from the current state, which
	// is the first time and each time after it broke, so that a change made
	// while it was down is seen as a state to re-read, not an event.
	gen atomic.Uint64
}

// Set is the watches one component's passes depend on.
type Set struct {
	client  client.WithWatch
	trigger func()
	// Changed, when set, runs whenever a watch comes up or goes down. Set
	// it before Start.
	Changed func()
	// Retry is the wait before a broken watch is restarted. Zero means
	// one second.
	Retry time.Duration
	// ReopenGrace is how long a watch the server closed may take to be
	// opened again before it counts as down. A server closes watches from
	// time to time and the next one opens within milliseconds, which must
	// not interrupt what the watch confirms; one that does not open is a
	// watch that reports nothing. Zero means 2 seconds.
	ReopenGrace time.Duration
	// MinOpenInterval is the least time between two opens of one watch,
	// so a server that closes every watch at once cannot make it spin.
	// Zero means 250 milliseconds.
	MinOpenInterval time.Duration

	mu      sync.Mutex
	watches []*Watch
}

// NewSet returns a Set that reads through c and calls notify for every
// event that matches one of its watches, and whenever a watch is established
// again: the pass it wakes then reads what the dead watch did not report.
func NewSet(c client.WithWatch, notify func(), watches ...*Watch) *Set {
	return &Set{client: c, trigger: notify, watches: watches}
}

// Live reports whether every watch is established. A watch that is down
// reports nothing, so what a pass confirmed before it went down is no longer
// confirmed by it.
func (s *Set) Live() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, w := range s.watches {
		if !w.live.Load() {
			return false
		}
	}
	return true
}

// Gen identifies the watches' current run. It changes whenever any watch
// restarts from the current state, so a pass records it at its start, and
// what the pass confirmed is current only while Gen still returns it.
func (s *Set) Gen() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	var gen uint64
	for _, w := range s.watches {
		gen += w.gen.Load()
	}
	return gen
}

// Start runs every watch until ctx ends.
func (s *Set) Start(ctx context.Context) {
	for _, w := range s.watches {
		go s.run(ctx, w)
	}
}

func (s *Set) changed() {
	if s.Changed != nil {
		s.Changed()
	}
}

func (s *Set) run(ctx context.Context, w *Watch) {
	retry := s.Retry
	if retry == 0 {
		retry = time.Second
	}
	grace := s.ReopenGrace
	if grace == 0 {
		grace = 2 * time.Second
	}
	gap := s.MinOpenInterval
	if gap == 0 {
		gap = 250 * time.Millisecond
	}
	version := ""
	var opened time.Time
	for ctx.Err() == nil {
		if wait := gap - time.Since(opened); !opened.IsZero() && wait > 0 && !sleep(ctx, wait) {
			return
		}
		opened = time.Now()
		fresh := version == ""
		// A watch that was up stays up while it is opened again, unless
		// the open takes longer than grace.
		lapsed := &atomic.Bool{}
		var guard *time.Timer
		if !fresh && w.live.Load() {
			guard = time.AfterFunc(grace, func() {
				lapsed.Store(true)
				w.live.Store(false)
				s.changed()
			})
		}
		stream, err := s.open(ctx, w, version)
		if guard != nil {
			guard.Stop()
		}
		if meta.IsNoMatchError(err) {
			// The API has no such kind, as when a CRD is not installed.
			// Nothing exists to be watched, so the watch has nothing to
			// miss, and retrying would fail every second without a word.
			slog.Info("not watching a kind the API does not serve", "list", fmt.Sprintf("%T", w.List), "error", err)
			w.gen.Add(1)
			w.live.Store(true)
			s.trigger()
			s.changed()
			return
		}
		if err != nil {
			w.live.Store(false)
			s.changed()
			if apierrors.IsResourceExpired(err) || apierrors.IsGone(err) {
				version = ""
			}
			if !sleep(ctx, retry) {
				return
			}
			continue
		}
		if fresh || lapsed.Load() {
			// Down for longer than its grace, the watch reports the state
			// from where it resumed, but what a pass confirmed in between
			// was not vouched for: a new run.
			w.gen.Add(1)
			w.live.Store(true)
			// The state at the start is reported as events, but the
			// pass that reads it must not wait for them.
			s.trigger()
			s.changed()
		}
		last, ok := s.consume(ctx, w, stream)
		stream.Stop()
		if last != "" {
			version = last
		}
		if !ok {
			// An error ended the watch, which may have missed events.
			w.live.Store(false)
			version = ""
			s.changed()
			if !sleep(ctx, retry) {
				return
			}
		}
	}
}

func (s *Set) open(ctx context.Context, w *Watch, version string) (watch.Interface, error) {
	list := w.List.DeepCopyObject().(client.ObjectList)
	opts := append(append([]client.ListOption{}, w.Options...), &client.ListOptions{
		Raw: &metav1.ListOptions{ResourceVersion: version, AllowWatchBookmarks: true}})
	return s.client.Watch(ctx, list, opts...)
}

// consume reports the stream's events. It returns the last resource
// version read and whether the stream ended without an error: a stream the
// server closed can be resumed from that version, with no event missed.
func (s *Set) consume(ctx context.Context, w *Watch, stream watch.Interface) (string, bool) {
	known := map[types.UID]map[string]any{}
	last := ""
	for {
		select {
		case <-ctx.Done():
			return last, true
		case ev, open := <-stream.ResultChan():
			if !open {
				return last, true
			}
			if ev.Type == watch.Error {
				return "", false
			}
			obj, ok := ev.Object.(client.Object)
			if !ok {
				continue
			}
			if v := obj.GetResourceVersion(); v != "" {
				last = v
			}
			if ev.Type == watch.Bookmark || w.Match != nil && !w.Match(obj) {
				continue
			}
			uid := obj.GetUID()
			switch {
			case ev.Type == watch.Deleted:
				delete(known, uid)
			case w.IgnoreStatus:
				now := withoutStatus(obj)
				before, seen := known[uid]
				known[uid] = now
				if ev.Type == watch.Modified && seen && equality.Semantic.DeepEqual(before, now) {
					continue
				}
			}
			s.trigger()
		}
	}
}

// withoutStatus returns obj as the API stores it, less what a status write
// changes: its status, resource version and managed fields.
func withoutStatus(obj client.Object) map[string]any {
	fields, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		// Never equal to anything, so the event is reported.
		return map[string]any{"error": err.Error()}
	}
	delete(fields, "status")
	if metadata, ok := fields["metadata"].(map[string]any); ok {
		delete(metadata, "resourceVersion")
		delete(metadata, "managedFields")
	}
	return fields
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Watching returns c with its watches opened through watcher. A client with a
// request timeout, as the components use for their reads and writes, would
// end every watch when the timeout passes, so the watches need a client of
// their own that has none.
func Watching(c client.Client, watcher client.WithWatch) client.WithWatch {
	return watching{Client: c, watcher: watcher}
}

type watching struct {
	client.Client
	watcher client.WithWatch
}

func (w watching) Watch(
	ctx context.Context, list client.ObjectList, opts ...client.ListOption,
) (watch.Interface, error) {
	return w.watcher.Watch(ctx, list, opts...)
}
