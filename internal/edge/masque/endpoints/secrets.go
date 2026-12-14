// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package endpoints

import (
	"context"
	"sync"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"go.datum.net/galactic/internal/edge/masque/wake"
)

// secretWatches holds one watch per Secret the endpoints reference. The
// provider may list and watch only the Secrets its operator names, so each
// watch selects its one Secret by name, which RBAC can authorize against the
// same names it grants get on. A watch lives while an endpoint references its
// Secret: it starts with the pass that first sees the reference, and stops
// only when a complete pass shows that none does.
type secretWatches struct {
	mu   sync.Mutex
	sets map[string]*secretWatch
}

type secretWatch struct {
	set    *wake.Set
	cancel context.CancelFunc
}

// SecretLive implements SecretLiveness.
func (w *secretWatches) SecretLive(name string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	t, ok := w.sets[name]
	return ok && t.set.Live()
}

// SecretGen implements SecretLiveness. A Secret with no watch is in run 0.
func (w *secretWatches) SecretGen(name string) uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	if t, ok := w.sets[name]; ok {
		return t.set.Gen()
	}
	return 0
}

// follow starts the watch of every name that has none, and, when complete,
// stops the watch of every name not in names. notify runs for each event and
// changed whenever a watch comes up or goes down.
func (w *secretWatches) follow(ctx context.Context, watcher client.WithWatch, namespace string,
	names map[string]bool, complete bool, notify, changed func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.sets == nil {
		w.sets = map[string]*secretWatch{}
	}
	if complete {
		for name, t := range w.sets {
			if !names[name] {
				t.cancel()
				delete(w.sets, name)
			}
		}
	}
	for name := range names {
		if _, ok := w.sets[name]; ok {
			continue
		}
		wctx, cancel := context.WithCancel(ctx)
		set := wake.NewSet(watcher, notify, &wake.Watch{List: &corev1.SecretList{},
			Options: []client.ListOption{client.InNamespace(namespace), client.MatchingFields{"metadata.name": name}}})
		set.Changed = changed
		set.Start(wctx)
		w.sets[name] = &secretWatch{set: set, cancel: cancel}
	}
}

// names returns the names being watched.
func (w *secretWatches) names() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]string, 0, len(w.sets))
	for name := range w.sets {
		out = append(out, name)
	}
	return out
}
