// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// recorded is go test -json output: a build-output line that is not JSON, a
// fast package, a package with one 42s test, and a parent whose time comes
// from its two subtests.
const recorded = `# go.datum.net/galactic/internal/example [build output]
{"Action":"run","Package":"go.datum.net/galactic/internal/fast","Test":"TestQuick"}
{"Action":"pass","Package":"go.datum.net/galactic/internal/fast","Test":"TestQuick","Elapsed":0.01}
{"Action":"pass","Package":"go.datum.net/galactic/internal/fast","Elapsed":0.5}
{"Action":"pass","Package":"go.datum.net/galactic/internal/slow","Test":"TestWaitsForRealTime","Elapsed":42.37}
{"Action":"pass","Package":"go.datum.net/galactic/internal/slow","Test":"TestTable/a","Elapsed":3}
{"Action":"pass","Package":"go.datum.net/galactic/internal/slow","Test":"TestTable/b","Elapsed":2}
{"Action":"pass","Package":"go.datum.net/galactic/internal/slow","Test":"TestTable","Elapsed":5}
{"Action":"pass","Package":"go.datum.net/galactic/internal/slow","Elapsed":47.5}
{"Action":"pass","Package":"go.datum.net/galactic/internal/mid","Test":"TestMid","Elapsed":9}
{"Action":"pass","Package":"go.datum.net/galactic/internal/mid","Elapsed":9.5}
`

const withinBudget = `{"Action":"pass","Package":"example.test/a","Test":"TestA","Elapsed":1.5}
{"Action":"pass","Package":"example.test/a","Elapsed":2}
`

func runSlowtests(t *testing.T, input string, args ...string) (code int, stderr, summary string) {
	t.Helper()
	sumPath := filepath.Join(t.TempDir(), "summary.md")
	var errBuf bytes.Buffer
	code = run(append([]string{"-summary", sumPath}, args...), strings.NewReader(input), &errBuf, func(string) string { return "" })
	data, err := os.ReadFile(sumPath)
	if err != nil {
		t.Fatal(err)
	}
	return code, errBuf.String(), string(data)
}

func TestOverBudgetTestFailsAndIsNamed(t *testing.T) {
	code, stderr, _ := runSlowtests(t, recorded, "-budget", "30s")
	if code == 0 {
		t.Fatal("exit code = 0, want non-zero")
	}
	want := "go.datum.net/galactic/internal/slow TestWaitsForRealTime took 42.37s"
	if !strings.Contains(stderr, want) {
		t.Errorf("stderr does not name the slow test, want %q in:\n%s", want, stderr)
	}
	for _, other := range []string{"TestQuick", "TestMid", "TestTable"} {
		if strings.Contains(stderr, other) {
			t.Errorf("stderr names %s, which is within budget:\n%s", other, stderr)
		}
	}
}

func TestWithinBudgetPasses(t *testing.T) {
	code, stderr, summary := runSlowtests(t, withinBudget, "-budget", "30s")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr:\n%s", code, stderr)
	}
	if !strings.Contains(summary, "No test ran longer than the 30s budget.") {
		t.Errorf("summary does not say the budget held:\n%s", summary)
	}
}

func TestSummaryListsPackagesByDescendingDuration(t *testing.T) {
	_, _, summary := runSlowtests(t, recorded, "-budget", "30s")
	order := []string{
		"`go.datum.net/galactic/internal/slow` | 47.5s",
		"`go.datum.net/galactic/internal/mid` | 9.5s",
		"`go.datum.net/galactic/internal/fast` | 500ms",
	}
	prev := -1
	for _, line := range order {
		i := strings.Index(summary, "| "+line)
		if i < 0 {
			t.Fatalf("summary has no package row %q:\n%s", line, summary)
		}
		if i < prev {
			t.Errorf("package row %q is out of descending order:\n%s", line, summary)
		}
		prev = i
	}
}

func TestSummaryListsTestsByDescendingDuration(t *testing.T) {
	_, _, summary := runSlowtests(t, recorded, "-budget", "30s", "-top", "2")
	tests := summary[strings.Index(summary, "### Slowest"):]
	if !strings.HasPrefix(tests, "### Slowest 2 tests") {
		t.Fatalf("summary does not honor -top:\n%s", tests)
	}
	slow, mid := strings.Index(tests, "`TestWaitsForRealTime`"), strings.Index(tests, "`TestMid`")
	if slow < 0 || mid < 0 || slow > mid {
		t.Errorf("tests are not ranked slowest first:\n%s", tests)
	}
	if strings.Contains(tests, "TestQuick") {
		t.Errorf("summary lists a third test with -top 2:\n%s", tests)
	}
}

func TestAllowlistedSlowTestPasses(t *testing.T) {
	allow := filepath.Join(t.TempDir(), "allowlist.txt")
	text := "# known slow\n\ngo.datum.net/galactic/internal/slow   TestWaitsForRealTime\n"
	if err := os.WriteFile(allow, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	code, stderr, _ := runSlowtests(t, recorded, "-budget", "30s", "-allowlist", allow)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 for an allowlisted test; stderr:\n%s", code, stderr)
	}
}

func TestParentIsNotBlamedForSubtests(t *testing.T) {
	// TestTable took 5s in total across subtests of 3s and 2s. With a 4s budget
	// neither subtest is over, so the parent's 5s must not fail the run.
	code, stderr, _ := runSlowtests(t, recorded, "-budget", "4s", "-allowlist", writeAllowlist(t, "go.datum.net/galactic/internal/slow TestWaitsForRealTime\ngo.datum.net/galactic/internal/mid TestMid"))
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr:\n%s", code, stderr)
	}
	// A subtest over budget is reported once, at the subtest.
	code, stderr, _ = runSlowtests(t, recorded, "-budget", "2500ms", "-allowlist", writeAllowlist(t, "go.datum.net/galactic/internal/slow TestWaitsForRealTime\ngo.datum.net/galactic/internal/mid TestMid"))
	if code == 0 || strings.Count(stderr, "test over budget") != 1 || !strings.Contains(stderr, "TestTable/a took 3s") {
		t.Fatalf("want exactly TestTable/a reported (exit %d):\n%s", code, stderr)
	}
}

func writeAllowlist(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "allowlist.txt")
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestBadArguments(t *testing.T) {
	for _, args := range [][]string{{"-budget", "0s"}, {"-allowlist", "/nonexistent/allowlist.txt"}, {"a", "b"}} {
		var errBuf bytes.Buffer
		if code := run(args, strings.NewReader(""), &errBuf, func(string) string { return "" }); code != 2 {
			t.Errorf("run(%v) = %d, want 2", args, code)
		}
	}
}

func TestEmptyInputWarns(t *testing.T) {
	code, stderr, _ := runSlowtests(t, "# build failed\n")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if !strings.Contains(stderr, "nothing was checked") {
		t.Errorf("stderr does not warn about empty input:\n%s", stderr)
	}
}
