// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package instrumentation

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestDescriptorPackages checks that the narrowed load keeps every package a
// descriptor can sit in: one found through an aliased import, and one added
// after the others. TestCustomCollectorLabels then checks the labels of every
// descriptor in the packages returned, so a reserved label in a package added
// later is still reported.
func TestDescriptorPackages(t *testing.T) {
	const withDesc = `package %s

import prom "github.com/prometheus/client_golang/prometheus"

var d = prom.NewDesc("x", "h", []string{"cluster"}, nil)
`
	files := map[string]string{
		"a/a.go":             "package a\n\nfunc F() {}\n",
		"b/b.go":             fmt.Sprintf(withDesc, "b"),
		"nested/deep/c.go":   fmt.Sprintf(withDesc, "deep"),
		"root.go":            fmt.Sprintf(withDesc, "root"),
		"d/d_test.go":        fmt.Sprintf(withDesc, "d"),
		"testdata/e/e.go":    fmt.Sprintf(withDesc, "e"),
		".hidden/f/f.go":     fmt.Sprintf(withDesc, "f"),
		"win/w_windows.go":   fmt.Sprintf(withDesc, "win"),
		"tagged/t.go":        "//go:build ignore\n\n" + fmt.Sprintf(withDesc, "tagged"),
		"other/g.go":         "package other\n\nimport \"fmt\"\n\nfunc NewDesc() { fmt.Println() }\n",
		"submodule/go.mod":   "module example.com/sub\n",
		"submodule/sub/s.go": fmt.Sprintf(withDesc, "sub"),
	}
	root := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range files {
		write(name, body)
	}

	want := []string{modulePath, modulePath + "/b", modulePath + "/nested/deep"}
	if got := descriptorPackages(t, root); !slices.Equal(got, want) {
		t.Errorf("descriptorPackages = %v, want %v", got, want)
	}

	// A package added later is found without any list to update.
	write("later/l.go", fmt.Sprintf(withDesc, "later"))
	later := []string{modulePath, modulePath + "/b", modulePath + "/later", modulePath + "/nested/deep"}
	if got := descriptorPackages(t, root); !slices.Equal(got, later) {
		t.Errorf("after adding a package, descriptorPackages = %v, want %v", got, later)
	}
}
