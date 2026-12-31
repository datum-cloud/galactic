// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Command testshard splits the unit test packages across parallel CI jobs and
// merges the jobs' coverage profiles back into one.
//
//	testshard plan -shards 4 -index 0 [-timings FILE] ./api/... ./internal/...
//	testshard merge -o coverage.out shard-0.out shard-1.out ...
//
// plan prints the import paths that shard INDEX runs, one per line. It lists
// the packages with go list, so a new package joins a shard with no list to
// edit. Packages are placed longest first on the lightest shard, which makes
// the result depend only on the package list and the timings, never on the
// order of the input or on the run.
//
// The timings file holds one "<package import path> <seconds>" per line. Blank
// lines and lines starting with # are ignored. A package the file does not
// name gets the median of the named ones, or weight 1 for all of them when
// there is no file, which splits the packages by count.
//
// merge unions Go cover profiles. A block that appears in several profiles
// has its counts added (the larger count in set mode).
package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, goList))
}

const (
	cmdPlan  = "plan"
	cmdMerge = "merge"

	usage = "usage: testshard plan -shards N -index I [-timings FILE] PATTERN [PATTERN ...]\n" +
		"       testshard merge -o OUT PROFILE [PROFILE ...]"
)

// say writes one line to w. Output to a closed or full stream has nowhere
// better to be reported, so the write error is dropped.
func say(w io.Writer, a ...any) {
	_, _ = fmt.Fprintln(w, a...)
}

func run(args []string, stdout, stderr io.Writer, list func(patterns []string) ([]string, error)) int {
	if len(args) == 0 {
		say(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case cmdPlan:
		err = runPlan(args[1:], stdout, list)
	case cmdMerge:
		err = runMerge(args[1:])
	default:
		err = errors.New(usage)
	}
	if err != nil {
		say(stderr, "testshard:", err)
		return 2
	}
	return 0
}

func runPlan(args []string, stdout io.Writer, list func([]string) ([]string, error)) error {
	fs := flag.NewFlagSet(cmdPlan, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	shards := fs.Int("shards", 0, "number of shards")
	index := fs.Int("index", -1, "zero-based shard to print")
	timingsFile := fs.String("timings", "", "file of \"<package> <seconds>\" lines")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *shards < 1 || *index < 0 || *index >= *shards || fs.NArg() == 0 {
		return errors.New(usage)
	}
	var weights map[string]float64
	if *timingsFile != "" {
		data, err := os.ReadFile(*timingsFile)
		if err != nil {
			return err
		}
		if weights, err = parseTimings(string(data)); err != nil {
			return err
		}
	}
	pkgs, err := list(fs.Args())
	if err != nil {
		return err
	}
	for _, p := range partition(pkgs, weights, *shards)[*index] {
		say(stdout, p)
	}
	return nil
}

func goList(patterns []string) ([]string, error) {
	// -e keeps a package that fails to load (for example a missing generated
	// file) in the list, so it fails in its shard rather than vanishing.
	args := append([]string{"list", "-e", "-f", "{{.ImportPath}}"}, patterns...)
	cmd := exec.CommandContext(context.Background(), "go", args...)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %w", err)
	}
	return strings.Fields(string(out)), nil
}

func parseTimings(text string) (map[string]float64, error) {
	weights := map[string]float64{}
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 {
			return nil, fmt.Errorf("timings line %d: want \"<package> <seconds>\"", i+1)
		}
		w, err := strconv.ParseFloat(f[1], 64)
		if err != nil || w < 0 {
			return nil, fmt.Errorf("timings line %d: bad seconds %q", i+1, f[1])
		}
		weights[f[0]] = w
	}
	return weights, nil
}

// partition returns n shards that together hold every distinct package once.
// Each shard is sorted, and the result does not depend on the input order.
func partition(pkgs []string, weights map[string]float64, n int) [][]string {
	uniq := slices.Clone(pkgs)
	slices.Sort(uniq)
	uniq = slices.Compact(uniq)

	fallback := medianWeight(uniq, weights)
	weight := func(p string) float64 {
		if w, ok := weights[p]; ok {
			return w
		}
		return fallback
	}
	slices.SortStableFunc(uniq, func(a, b string) int {
		switch wa, wb := weight(a), weight(b); {
		case wa > wb:
			return -1
		case wa < wb:
			return 1
		}
		return strings.Compare(a, b)
	})

	shards := make([][]string, n)
	load := make([]float64, n)
	for _, p := range uniq {
		lightest := 0
		for i := 1; i < n; i++ {
			if load[i] < load[lightest] {
				lightest = i
			}
		}
		shards[lightest] = append(shards[lightest], p)
		load[lightest] += weight(p)
	}
	for _, s := range shards {
		slices.Sort(s)
	}
	return shards
}

// medianWeight is the weight of a package with no recorded time: the median of
// those that have one, or 1 when none do.
func medianWeight(pkgs []string, weights map[string]float64) float64 {
	var known []float64
	for _, p := range pkgs {
		if w, ok := weights[p]; ok {
			known = append(known, w)
		}
	}
	if len(known) == 0 {
		return 1
	}
	slices.Sort(known)
	mid := len(known) / 2
	if len(known)%2 == 1 {
		return known[mid]
	}
	return (known[mid-1] + known[mid]) / 2
}

func runMerge(args []string) error {
	fs := flag.NewFlagSet(cmdMerge, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	out := fs.String("o", "", "merged profile to write")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" || fs.NArg() == 0 {
		return errors.New(usage)
	}
	var profiles []io.Reader
	for _, name := range fs.Args() {
		data, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		profiles = append(profiles, bytes.NewReader(data))
	}
	merged, err := mergeProfiles(profiles)
	if err != nil {
		return err
	}
	return os.WriteFile(*out, []byte(merged), 0o644)
}

// mergeProfiles unions Go cover profiles. They must share one mode.
func mergeProfiles(profiles []io.Reader) (string, error) {
	mode := ""
	counts := map[string]int64{}
	for i, r := range profiles {
		sc := bufio.NewScanner(r)
		sc.Buffer(nil, 1<<20)
		first := true
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			if first {
				first = false
				m, ok := strings.CutPrefix(line, "mode: ")
				if !ok {
					return "", fmt.Errorf("profile %d: first line %q is not a mode line", i, line)
				}
				if mode != "" && m != mode {
					return "", fmt.Errorf("profile %d: mode %q differs from %q", i, m, mode)
				}
				mode = m
				continue
			}
			// "<file>:<start>,<end> <statements> <count>"
			cut := strings.LastIndexByte(line, ' ')
			if cut < 0 {
				return "", fmt.Errorf("profile %d: bad block %q", i, line)
			}
			n, err := strconv.ParseInt(line[cut+1:], 10, 64)
			if err != nil {
				return "", fmt.Errorf("profile %d: bad count in %q", i, line)
			}
			key := line[:cut]
			if mode == "set" {
				counts[key] = max(counts[key], n)
			} else {
				counts[key] += n
			}
		}
		if err := sc.Err(); err != nil {
			return "", fmt.Errorf("profile %d: %w", i, err)
		}
		if first {
			return "", fmt.Errorf("profile %d is empty", i)
		}
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	b.WriteString("mode: " + mode + "\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "%s %d\n", k, counts[k])
	}
	return b.String(), nil
}
