// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package manifests

import (
	"bufio"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// inRepoDocsPrefix is how an alert's runbook_url points into this
// repository's own docs. Links to other repositories' runbooks are not
// checked here.
const inRepoDocsPrefix = "/datum-cloud/galactic/blob/main/"

// githubSlug returns the anchor GitHub gives a heading: lowercased, with
// everything but letters, digits, spaces, hyphens and underscores removed,
// and spaces turned into hyphens.
func githubSlug(heading string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(heading)) {
		switch {
		case r == ' ':
			b.WriteByte('-')
		case r == '-' || r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r > 127 && isLetter(r):
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isLetter(r rune) bool { return strings.ToLower(string(r)) != strings.ToUpper(string(r)) }

var headingRE = regexp.MustCompile(`^ {0,3}#{1,6}[ \t]+(.*?)[ \t#]*$`)

// markdownAnchors returns every anchor the headings of the Markdown file at
// path produce, repeated headings getting GitHub's -1, -2 suffixes. Headings
// in fenced code blocks are not headings.
func markdownAnchors(t *testing.T, path string) map[string]bool {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	anchors := map[string]bool{}
	seen := map[string]int{}
	inFence := false
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(strings.TrimSpace(line), "```") || strings.HasPrefix(strings.TrimSpace(line), "~~~") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		m := headingRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		slug := githubSlug(m[1])
		if n := seen[slug]; n > 0 {
			anchors[slug+"-"+string(rune('0'+n))] = true
			if n >= 9 {
				t.Fatalf("%s: heading %q repeats too often for this check", path, m[1])
			}
		} else {
			anchors[slug] = true
		}
		seen[slug]++
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return anchors
}

func TestGitHubSlug(t *testing.T) {
	for heading, want := range map[string]string{
		"GalacticMasqueLeaseLost":      "galacticmasqueleaselost",
		"Lease lost, again (MASQUE)":   "lease-lost-again-masque",
		"`galactic-edge` metrics_down": "galactic-edge-metrics_down",
		"  Padded  ":                   "padded",
	} {
		if got := githubSlug(heading); got != want {
			t.Errorf("githubSlug(%q) = %q, want %q", heading, got, want)
		}
	}
}

// TestAlertRunbookAnchorsResolve checks that every alert in
// config/monitoring/prometheusrule.yaml whose runbook_url points into this
// repository's docs names a file that exists and an anchor that a heading in
// it produces, so an operator paged by a MASQUE or Edge alert lands on its
// section. Runbooks that live in other repositories are not checked.
func TestAlertRunbookAnchorsResolve(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "config", "monitoring", "prometheusrule.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var rule struct {
		Spec struct {
			Groups []struct {
				Rules []struct {
					Alert       string            `json:"alert"`
					Annotations map[string]string `json:"annotations"`
				} `json:"rules"`
			} `json:"groups"`
		} `json:"spec"`
	}
	if err := yaml.Unmarshal(data, &rule); err != nil {
		t.Fatal(err)
	}

	anchors := map[string]map[string]bool{}
	var checked, masque int
	for _, g := range rule.Spec.Groups {
		for _, r := range g.Rules {
			if r.Alert == "" {
				continue
			}
			raw := r.Annotations["runbook_url"]
			if raw == "" {
				t.Errorf("%s has no runbook_url", r.Alert)
				continue
			}
			u, err := url.Parse(raw)
			if err != nil {
				t.Errorf("%s: runbook_url %q: %v", r.Alert, raw, err)
				continue
			}
			if u.Host != "github.com" || !strings.HasPrefix(u.Path, inRepoDocsPrefix) {
				continue
			}
			checked++
			if strings.Contains(r.Alert, "Masque") || strings.Contains(r.Alert, "Edge") {
				masque++
			}
			rel := strings.TrimPrefix(u.Path, inRepoDocsPrefix)
			path := filepath.Join("..", "..", filepath.FromSlash(rel))
			if _, err := os.Stat(path); err != nil {
				t.Errorf("%s: runbook_url %q: %v", r.Alert, raw, err)
				continue
			}
			if u.Fragment == "" {
				t.Errorf("%s: runbook_url %q has no anchor", r.Alert, raw)
				continue
			}
			if anchors[path] == nil {
				anchors[path] = markdownAnchors(t, path)
			}
			if !anchors[path][u.Fragment] {
				t.Errorf("%s: runbook_url %q: no heading in %s produces anchor #%s", r.Alert, raw, rel, u.Fragment)
			}
		}
	}
	// Positive control: the links are found, so the check cannot pass
	// without reading any.
	if masque == 0 {
		t.Fatal("no MASQUE or Edge alert links into this repository's docs")
	}
	t.Logf("checked %d in-repo runbook links (%d MASQUE or Edge)", checked, masque)
}
