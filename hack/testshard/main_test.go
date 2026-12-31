// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	flagIndex  = "-index"
	flagShards = "-shards"
	allPkgs    = "./..."
)

func pkgList(n int) []string {
	p := make([]string, 0, n)
	for i := range n {
		p = append(p, fmt.Sprintf("go.datum.net/galactic/internal/p%03d", i))
	}
	return p
}

func flatten(shards [][]string) []string {
	all := slices.Concat(shards...)
	slices.Sort(all)
	return all
}

func TestPartitionPlacesEveryPackageInExactlyOneShard(t *testing.T) {
	pkgs := pkgList(37)
	for _, n := range []int{1, 2, 4, 7, 50} {
		shards := partition(pkgs, nil, n)
		if len(shards) != n {
			t.Fatalf("n=%d: got %d shards", n, len(shards))
		}
		if got, want := flatten(shards), slices.Sorted(slices.Values(pkgs)); !reflect.DeepEqual(got, want) {
			t.Fatalf("n=%d: shards hold %d packages, want each of %d exactly once", n, len(got), len(want))
		}
	}
}

func TestPartitionPicksUpNewPackageWithoutListEdit(t *testing.T) {
	pkgs := pkgList(20)
	added := "go.datum.net/galactic/internal/brandnew"
	shards := partition(append(slices.Clone(pkgs), added), nil, 4)
	found := 0
	for _, s := range shards {
		found += strings.Count(strings.Join(s, "\n")+"\n", added+"\n")
	}
	if found != 1 {
		t.Fatalf("new package appears %d times, want 1", found)
	}
	if len(flatten(shards)) != len(pkgs)+1 {
		t.Fatalf("shards hold %d packages, want %d", len(flatten(shards)), len(pkgs)+1)
	}
}

func TestPartitionDropsDuplicateInput(t *testing.T) {
	shards := partition([]string{"a", "b", "a"}, nil, 2)
	if got := flatten(shards); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("got %v", got)
	}
}

func TestPartitionIsDeterministic(t *testing.T) {
	pkgs := pkgList(60)
	weights := map[string]float64{}
	for i, p := range pkgs[:40] {
		weights[p] = float64(i%9 + 1)
	}
	want := partition(pkgs, weights, 5)
	for range 20 {
		if got := partition(pkgs, weights, 5); !reflect.DeepEqual(got, want) {
			t.Fatal("repeated run gave a different partition")
		}
	}
	shuffled := slices.Clone(pkgs)
	rng := rand.New(rand.NewSource(1))
	rng.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
	if got := partition(shuffled, weights, 5); !reflect.DeepEqual(got, want) {
		t.Fatal("input order changed the partition")
	}
}

func TestPartitionBalancesByTiming(t *testing.T) {
	// One slow package and many fast ones: a count split puts the slow one with
	// as many fast ones as any other shard, the timing split keeps it nearly alone.
	pkgs := pkgList(12)
	weights := map[string]float64{pkgs[0]: 100}
	for _, p := range pkgs[1:] {
		weights[p] = 10
	}
	load := func(shards [][]string) float64 {
		var worst float64
		for _, s := range shards {
			var sum float64
			for _, p := range s {
				sum += weights[p]
			}
			worst = max(worst, sum)
		}
		return worst
	}
	timed := load(partition(pkgs, weights, 3))
	counted := load(partition(pkgs, nil, 3))
	if timed >= counted {
		t.Fatalf("timing-aware worst shard %v is not below count-based %v", timed, counted)
	}
	if timed != 100 {
		t.Fatalf("worst shard = %v, want the slow package alone at 100", timed)
	}
}

func TestMedianFallbackForUntimedPackages(t *testing.T) {
	weights := map[string]float64{"a": 1, "b": 3, "c": 100}
	if got := medianWeight([]string{"a", "b", "c", "d"}, weights); got != 3 {
		t.Fatalf("median = %v, want 3", got)
	}
	if got := medianWeight([]string{"a", "b"}, map[string]float64{}); got != 1 {
		t.Fatalf("no timings: weight = %v, want 1", got)
	}
}

func TestParseTimings(t *testing.T) {
	got, err := parseTimings("# comment\n\nx/a 1.5\nx/b 20\n")
	if err != nil || got["x/a"] != 1.5 || got["x/b"] != 20 || len(got) != 2 {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, bad := range []string{"x/a", "x/a one", "x/a -1", "x/a 1 2"} {
		if _, err := parseTimings(bad); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
}

func merge(t *testing.T, profiles ...string) (string, error) {
	t.Helper()
	readers := make([]io.Reader, len(profiles))
	for i, p := range profiles {
		readers[i] = strings.NewReader(p)
	}
	return mergeProfiles(readers)
}

func TestMergeProfilesContainsUnionOfShardProfiles(t *testing.T) {
	shard0 := "mode: atomic\nx/a.go:1.1,2.2 1 3\nx/a.go:3.1,4.2 2 0\n"
	shard1 := "mode: atomic\nx/b.go:1.1,2.2 4 5\n"
	shard2 := "mode: atomic\nx/c.go:9.1,9.9 1 0\nx/a.go:3.1,4.2 2 7\n"
	got, err := merge(t, shard0, shard1, shard2)
	if err != nil {
		t.Fatal(err)
	}
	want := "mode: atomic\n" +
		"x/a.go:1.1,2.2 1 3\n" +
		"x/a.go:3.1,4.2 2 7\n" +
		"x/b.go:1.1,2.2 4 5\n" +
		"x/c.go:9.1,9.9 1 0\n"
	if got != want {
		t.Fatalf("merged profile:\n%s\nwant:\n%s", got, want)
	}
}

func TestMergeProfilesSumsCountsAndMaxesSet(t *testing.T) {
	got, err := merge(t, "mode: count\nx.go:1.1,2.2 1 2\n", "mode: count\nx.go:1.1,2.2 1 5\n")
	if err != nil || !strings.Contains(got, "x.go:1.1,2.2 1 7\n") {
		t.Fatalf("count mode: %q, %v", got, err)
	}
	got, err = merge(t, "mode: set\nx.go:1.1,2.2 1 1\n", "mode: set\nx.go:1.1,2.2 1 0\n")
	if err != nil || !strings.Contains(got, "x.go:1.1,2.2 1 1\n") {
		t.Fatalf("set mode: %q, %v", got, err)
	}
}

func TestMergeProfilesRejectsBadInput(t *testing.T) {
	cases := map[string][]string{
		"mode mismatch": {"mode: set\nx.go:1.1,2.2 1 1\n", "mode: atomic\nx.go:1.1,2.2 1 1\n"},
		"no mode line":  {"x.go:1.1,2.2 1 1\n"},
		"empty profile": {""},
		"bad count":     {"mode: set\nx.go:1.1,2.2 1 many\n"},
	}
	for name, in := range cases {
		if _, err := merge(t, in...); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestPlanCommandPrintsOneShard(t *testing.T) {
	list := func([]string) ([]string, error) { return []string{"p/a", "p/b", "p/c", "p/d"}, nil }
	all := make([]string, 0, 4)
	for i := range 2 {
		var out, errb bytes.Buffer
		args := []string{cmdPlan, flagShards, "2", flagIndex, strconv.Itoa(i), allPkgs}
		if code := run(args, &out, &errb, list); code != 0 {
			t.Fatalf("shard %d: exit %d: %s", i, code, errb.String())
		}
		all = append(all, strings.Fields(out.String())...)
	}
	slices.Sort(all)
	if !reflect.DeepEqual(all, []string{"p/a", "p/b", "p/c", "p/d"}) {
		t.Fatalf("shards printed %v", all)
	}
}

func TestPlanCommandRejectsBadFlags(t *testing.T) {
	list := func([]string) ([]string, error) { return nil, nil }
	for _, args := range [][]string{
		{}, {cmdPlan},
		{cmdPlan, flagShards, "2", flagIndex, "2", allPkgs},
		{cmdPlan, flagShards, "0", flagIndex, "0", allPkgs},
		{cmdPlan, flagShards, "2", flagIndex, "0"}, {cmdMerge}, {"nope"},
	} {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb, list); code == 0 {
			t.Errorf("%v: want a non-zero exit", args)
		}
	}
}

func TestMergeCommandWritesFile(t *testing.T) {
	dir := t.TempDir()
	a, b, out := filepath.Join(dir, "a"), filepath.Join(dir, "b"), filepath.Join(dir, "out")
	_ = os.WriteFile(a, []byte("mode: atomic\nx.go:1.1,2.2 1 1\n"), 0o600)
	_ = os.WriteFile(b, []byte("mode: atomic\ny.go:1.1,2.2 1 2\n"), 0o600)
	if code := run([]string{cmdMerge, "-o", out, a, b}, os.Stdout, os.Stderr, nil); code != 0 {
		t.Fatalf("exit %d", code)
	}
	data, _ := os.ReadFile(out)
	if string(data) != "mode: atomic\nx.go:1.1,2.2 1 1\ny.go:1.1,2.2 1 2\n" {
		t.Fatalf("got %q", data)
	}
}
