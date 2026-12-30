// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

// Command slowtests reads `go test -json` output and fails when any test ran
// longer than a time budget. It also writes a ranked timing table, packages by
// duration and the slowest tests, in markdown for a CI job summary.
//
//	go test -json ./... | tee test.json
//	slowtests -budget 30s -allowlist hack/slowtests/allowlist.txt test.json
//
// A test is measured only when it has no subtests, so a parent is not blamed
// for the time its subtests take. The report is written to the file named by
// -summary, which defaults to $GITHUB_STEP_SUMMARY; with neither it is
// skipped. Lines that are not test events, such as build output, are ignored.
//
// The allowlist holds one "<package import path> <test name>" per line for a
// test known to be slow. Blank lines and lines starting with # are ignored.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
)

type event struct {
	Action  string  `json:"Action"`
	Package string  `json:"Package"`
	Test    string  `json:"Test"`
	Elapsed float64 `json:"Elapsed"`
}

type timing struct {
	Package string
	Test    string // empty for a package
	Elapsed time.Duration
}

func (t timing) String() string {
	if t.Test == "" {
		return t.Package
	}
	return t.Package + " " + t.Test
}

type report struct {
	Packages []timing
	// Tests holds every test that has no subtests.
	Tests []timing
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stderr, os.Getenv))
}

func run(args []string, stdin io.Reader, stderr io.Writer, getenv func(string) string) int {
	fs := flag.NewFlagSet("slowtests", flag.ContinueOnError)
	fs.SetOutput(stderr)
	budget := fs.Duration("budget", 30*time.Second, "longest a single test may run")
	allowFile := fs.String("allowlist", "", "file of known slow tests, one \"<package> <test>\" per line")
	summaryFile := fs.String("summary", getenv("GITHUB_STEP_SUMMARY"),
		"file to append the markdown timing report to")
	top := fs.Int("top", 20, "number of slowest tests to list in the report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *budget <= 0 || fs.NArg() > 1 {
		say(stderr, "usage: slowtests [-budget D] [-allowlist FILE] [-summary FILE] [-top N] [FILE]")
		return 2
	}

	in := stdin
	if fs.NArg() == 1 {
		f, err := os.Open(fs.Arg(0))
		if err != nil {
			say(stderr, err)
			return 2
		}
		defer func() { _ = f.Close() }()
		in = f
	}
	allow := map[string]bool{}
	if *allowFile != "" {
		data, err := os.ReadFile(*allowFile)
		if err != nil {
			say(stderr, err)
			return 2
		}
		allow = parseAllowlist(string(data))
	}

	rep, err := parse(in)
	if err != nil {
		say(stderr, err)
		return 2
	}
	if len(rep.Packages) == 0 {
		say(stderr, "warning: no finished package in the test output; nothing was checked")
	}
	slow := rep.overBudget(*budget, allow)

	if *summaryFile != "" {
		f, err := os.OpenFile(*summaryFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			say(stderr, err)
			return 2
		}
		rep.writeSummary(f, *budget, *top, slow)
		if err := f.Close(); err != nil {
			say(stderr, err)
			return 2
		}
	}

	for _, t := range slow {
		sayf(stderr, "test over budget: %s took %s (budget %s)\n", t, round(t.Elapsed), *budget)
	}
	if len(slow) > 0 {
		sayf(stderr, "%d test(s) over the %s budget; speed them up, or list them in the allowlist\n",
			len(slow), *budget)
		return 1
	}
	return 0
}

func parseAllowlist(text string) map[string]bool {
	allow := map[string]bool{}
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		allow[strings.Join(strings.Fields(line), " ")] = true
	}
	return allow
}

// parse reads test2json events and returns the finished packages and the
// finished tests that have no subtests, each with its elapsed time.
func parse(r io.Reader) (*report, error) {
	var packages, tests []timing
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var ev event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue
		}
		if ev.Action != "pass" && ev.Action != "fail" {
			continue
		}
		t := timing{Package: ev.Package, Test: ev.Test, Elapsed: time.Duration(ev.Elapsed * float64(time.Second))}
		if ev.Test == "" {
			packages = append(packages, t)
		} else {
			tests = append(tests, t)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("reading test output: %w", err)
	}

	parents := map[string]bool{}
	for _, t := range tests {
		for name := t.Test; ; {
			i := strings.LastIndex(name, "/")
			if i < 0 {
				break
			}
			name = name[:i]
			parents[t.Package+" "+name] = true
		}
	}
	leaves := tests[:0]
	for _, t := range tests {
		if !parents[t.Package+" "+t.Test] {
			leaves = append(leaves, t)
		}
	}
	return &report{Packages: sortedByElapsed(packages), Tests: sortedByElapsed(leaves)}, nil
}

func sortedByElapsed(ts []timing) []timing {
	slices.SortStableFunc(ts, func(a, b timing) int {
		switch {
		case a.Elapsed > b.Elapsed:
			return -1
		case a.Elapsed < b.Elapsed:
			return 1
		}
		return strings.Compare(a.String(), b.String())
	})
	return ts
}

// overBudget returns the tests that ran longer than budget and are not
// allowlisted, slowest first.
func (r *report) overBudget(budget time.Duration, allow map[string]bool) []timing {
	var slow []timing
	for _, t := range r.Tests {
		if t.Elapsed > budget && !allow[t.String()] {
			slow = append(slow, t)
		}
	}
	return slow
}

func (r *report) writeSummary(w io.Writer, budget time.Duration, top int, slow []timing) {
	sayf(w, "## Test timing\n\nA test with subtests is measured by its subtests.\n\n")
	if len(slow) == 0 {
		sayf(w, "No test ran longer than the %s budget.\n\n", budget)
	} else {
		sayf(w, "**%d test(s) ran longer than the %s budget:**\n\n", len(slow), budget)
		for _, t := range slow {
			sayf(w, "- `%s` took %s\n", t, round(t.Elapsed))
		}
		say(w)
	}

	sayf(w, "### Packages by duration\n\n| Package | Duration |\n| --- | ---: |\n")
	for _, p := range r.Packages {
		sayf(w, "| `%s` | %s |\n", p.Package, round(p.Elapsed))
	}

	n := min(top, len(r.Tests))
	sayf(w, "\n### Slowest %d tests\n\n| Package | Test | Duration |\n| --- | --- | ---: |\n", n)
	for _, t := range r.Tests[:n] {
		sayf(w, "| `%s` | `%s` | %s |\n", t.Package, t.Test, round(t.Elapsed))
	}
	say(w)
}

// sayf and say write diagnostics and reports; a failed write has no
// useful recovery, so its error is dropped.
func sayf(w io.Writer, format string, args ...any) { _, _ = fmt.Fprintf(w, format, args...) }

func say(w io.Writer, args ...any) { _, _ = fmt.Fprintln(w, args...) }

func round(d time.Duration) time.Duration {
	return d.Round(10 * time.Millisecond)
}
