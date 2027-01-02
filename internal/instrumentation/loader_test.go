// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package instrumentation

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/gcexportdata"
	"golang.org/x/tools/go/packages"
)

// importerFunc adapts a function to types.Importer.
type importerFunc func(path string) (*types.Package, error)

func (f importerFunc) Import(path string) (*types.Package, error) { return f(path) }

// loadTyped loads the named packages with their syntax and type information,
// and type-checks them one at a time, on the calling goroutine.
//
// packages.Load can type-check the same packages, but it checks independent
// ones in parallel, and those checks share the types they import from the
// compiler's export data, which go/types expands lazily. Under the race
// detector the checks race on that expansion now and then and fail the test
// for a reason that has nothing to do with the code under test. Checking in
// sequence removes the concurrency and keeps one *types.Object per
// declaration across the packages, which the resolver relies on.
//
// Dependencies outside patterns are imported from export data, as
// packages.Load does without NeedDeps. Each named package is parsed and
// checked in full, after the named packages it imports.
func loadTyped(t *testing.T, patterns []string, buildFlags []string) []*packages.Package {
	t.Helper()
	roots, err := packages.Load(&packages.Config{
		Mode: packages.NeedName | packages.NeedModule | packages.NeedCompiledGoFiles | packages.NeedImports |
			packages.NeedDeps | packages.NeedExportFile,
		Dir:        moduleRoot,
		BuildFlags: buildFlags,
	}, patterns...)
	if err != nil {
		t.Fatal(err)
	}
	if packages.PrintErrors(roots) > 0 {
		t.Fatal("packages failed to load")
	}

	fset := token.NewFileSet()
	isRoot := map[string]bool{}
	for _, p := range roots {
		isRoot[p.PkgPath] = true
	}
	exported := map[string]*types.Package{}
	checked := map[string]*packages.Package{}
	var check func(p *packages.Package) error
	importFrom := func(from *packages.Package) importerFunc {
		return func(path string) (*types.Package, error) {
			if path == "unsafe" {
				return types.Unsafe, nil
			}
			dep := from.Imports[path]
			if dep == nil {
				return nil, fmt.Errorf("%s imports %s, which go list did not report", from.PkgPath, path)
			}
			if isRoot[dep.PkgPath] {
				if err := check(dep); err != nil {
					return nil, err
				}
				if checked[dep.PkgPath].Types == nil {
					return nil, fmt.Errorf("import cycle through %s", dep.PkgPath)
				}
				return checked[dep.PkgPath].Types, nil
			}
			// Reading one package's export data also adds stubs for the
			// packages it mentions; only a complete one has been read itself.
			if pkg := exported[dep.PkgPath]; pkg != nil && pkg.Complete() {
				return pkg, nil
			}
			if dep.ExportFile == "" {
				return nil, fmt.Errorf("no export data for %s", dep.PkgPath)
			}
			f, err := os.Open(dep.ExportFile)
			if err != nil {
				return nil, err
			}
			defer f.Close() //nolint:errcheck // a read-only file
			// Go 1.26 writes export files as archives, which Read alone does not
			// accept until Go 1.28; NewReader strips the archive header.
			in, err := gcexportdata.NewReader(f) //nolint:staticcheck // SA1019: see above
			if err != nil {
				return nil, fmt.Errorf("read export data of %s: %w", dep.PkgPath, err)
			}
			return gcexportdata.Read(in, fset, exported, dep.PkgPath)
		}
	}
	var problems []string
	check = func(p *packages.Package) error {
		if checked[p.PkgPath] != nil {
			return nil
		}
		// A placeholder stops a cycle, which Go does not allow, from recursing.
		checked[p.PkgPath] = &packages.Package{}
		files := make([]*ast.File, 0, len(p.CompiledGoFiles))
		for _, name := range p.CompiledGoFiles {
			f, err := parser.ParseFile(fset, name, nil, parser.ParseComments)
			if err != nil {
				return err
			}
			files = append(files, f)
		}
		info := &types.Info{
			Types:        map[ast.Expr]types.TypeAndValue{},
			Instances:    map[*ast.Ident]types.Instance{},
			Defs:         map[*ast.Ident]types.Object{},
			Uses:         map[*ast.Ident]types.Object{},
			Implicits:    map[ast.Node]types.Object{},
			Selections:   map[*ast.SelectorExpr]*types.Selection{},
			Scopes:       map[ast.Node]*types.Scope{},
			FileVersions: map[*ast.File]string{},
		}
		conf := types.Config{
			Importer: importFrom(p),
			Sizes:    types.SizesFor("gc", runtime.GOARCH),
			Error:    func(err error) { problems = append(problems, err.Error()) },
		}
		if p.Module != nil && p.Module.GoVersion != "" {
			conf.GoVersion = "go" + p.Module.GoVersion
		}
		pkg, _ := conf.Check(p.PkgPath, fset, files, info)
		// A dependency read from export data may import this package; it
		// must find the package checked from source, not a second copy.
		exported[p.PkgPath] = pkg
		checked[p.PkgPath] = &packages.Package{
			ID: p.ID, Name: p.Name, PkgPath: p.PkgPath, Fset: fset,
			Syntax: files, Types: pkg, TypesInfo: info,
		}
		return nil
	}
	for _, p := range roots {
		if err := check(p); err != nil {
			t.Fatal(err)
		}
	}
	if len(problems) > 0 {
		slices.Sort(problems)
		t.Fatalf("packages failed to type-check:\n%s", strings.Join(problems, "\n"))
	}
	out := make([]*packages.Package, len(roots))
	for i, p := range roots {
		out[i] = checked[p.PkgPath]
	}
	return out
}
