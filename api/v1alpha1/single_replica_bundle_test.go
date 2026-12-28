// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package v1alpha1_test

import (
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	"sigs.k8s.io/yaml"
)

// deploymentKind is the kind of the workloads the test checks.
var deploymentKind = reflect.TypeOf(appsv1.Deployment{}).Name()

// TestSingleReplicaBases renders the three bases that ship one replica and
// checks the Deployment runs a single pod with no replica-spreading
// anti-affinity and no PodDisruptionBudget, and leaves leader election on so
// a rollout that briefly runs two pods still elects one leader.
func TestSingleReplicaBases(t *testing.T) {
	repo := filepath.Join("..", "..")
	for _, b := range []struct {
		dir, deployment string
	}{
		{"config/galactic-controller/base", "galactic-controller"},
		{"config/fabric-router-controller/base", "fabric-router-controller"},
		{"config/fabric-api/base", "fabric-api-gateway"},
	} {
		t.Run(b.deployment, func(t *testing.T) {
			var found bool
			for _, o := range renderKustomization(t, filepath.Join(repo, b.dir), nil) {
				if o.GetKind() == "PodDisruptionBudget" {
					t.Errorf("%s renders PodDisruptionBudget %s: with one replica it blocks every node drain", b.dir, o.GetName())
				}
				if o.GetKind() != deploymentKind || o.GetName() != b.deployment {
					continue
				}
				found = true
				raw, err := o.MarshalJSON()
				if err != nil {
					t.Fatal(err)
				}
				var d appsv1.Deployment
				if err := yaml.Unmarshal(raw, &d); err != nil {
					t.Fatal(err)
				}
				if d.Spec.Replicas == nil {
					t.Errorf("%s: replicas unset, want 1", b.deployment)
				} else if *d.Spec.Replicas != 1 {
					t.Errorf("%s: replicas = %d, want 1", b.deployment, *d.Spec.Replicas)
				}
				if a := d.Spec.Template.Spec.Affinity; a != nil && a.PodAntiAffinity != nil {
					t.Errorf("%s: pod anti-affinity %+v, want none", b.deployment, *a.PodAntiAffinity)
				}
				for _, c := range d.Spec.Template.Spec.Containers {
					for _, arg := range append(slices.Clone(c.Args), c.Command...) {
						if strings.HasPrefix(arg, "--leader-elect=") && arg != "--leader-elect=true" {
							t.Errorf("%s: container %s sets %s, want leader election on", b.deployment, c.Name, arg)
						}
					}
				}
			}
			if !found {
				t.Errorf("%s renders no Deployment %s", b.dir, b.deployment)
			}
		})
	}
}
