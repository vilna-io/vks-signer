// Command entityliteral is the program behind `mise run lint:entityliteral`: a domain
// type that has a constructor is built by it, not by a composite literal in another
// layer.
//
// In every production file of the module outside the domain and the rehydration
// package it reports a composite literal, `invoice.Invoice{...}` or
// `&invoice.Invoice{...}` or an element of `[]invoice.Invoice{{...}}`, whose type
//
//   - is declared in a package under internal/domain,
//   - is exported, and
//   - has a constructor in its own package: New<Type> or Parse<Type>, or a bare New or
//     Parse whose first result is the type or a pointer to it,
//
// when it names at least one field. An empty literal is the zero value, which
// `var x T` builds as well and which a failure return uses, so it is not read.
//
// Three places may build such a value by literal and are not read: the files under
// internal/infrastructure/postgres/decode/, where a row is rehydrated (the rehydration
// seam; the rest of the adapter reads and writes through it),
// test files and directories named testutil, and the worker or adapter that observes a
// fact. That last one says so in its package
// comment, with a reason:
//
//	// entityliteral:observes reading.Block, reading.Tx: this worker reads the
//	// block and is the one place that holds all their fields.
//
// Only the types a literal builds in that package are covered, and the reason is
// required; a bare marker is still a finding. A type is named by its package name
// as the literal writes it, so an import alias is not matched: the finding stays.
//
// Only the directories named by -scope are read (internal/app, internal/workers,
// internal/transport, internal/infrastructure and internal/view by default); the
// domain builds its own values and the composition root builds none. A module with no
// domain directory has nothing to check and passes.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/types"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/gokern/werr/v2"
	"golang.org/x/tools/go/packages"
)

const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2

	defaultDomain   = "internal/domain"
	defaultScope    = "internal/app,internal/workers,internal/transport,internal/infrastructure,internal/view"
	rehydrationDir  = "internal/infrastructure/postgres/decode/"
	testSupportDir  = "testutil"
	observesMarker  = "entityliteral:observes"
	generatedPrefix = "// Code generated "
	generatedSuffix = " DO NOT EDIT."
)

// constructorPrefixes are the names a constructor of Type carries: New<Type> and
// Parse<Type>.
//
//nolint:gochecknoglobals // a fixed lookup table, not mutable state
var constructorPrefixes = []string{"New", "Parse"}

// config is what one run reads: where the domain is, which directories are checked,
// and the module path every directory is relative to.
type config struct {
	domain string
	scope  []string
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, nil))
}

// run loads the packages named by the arguments (./... when none) and returns the
// exit code: 0 when no constructor is bypassed, 1 when one is, 2 when the packages
// could not be loaded. env, when set, is the environment the loader runs under.
func run(args []string, stdout, stderr io.Writer, env []string) int {
	flags := flag.NewFlagSet("entityliteral", flag.ContinueOnError)
	flags.SetOutput(stderr)

	domain := flags.String("domain", defaultDomain, "module-relative directory holding the domain packages")
	scope := flags.String("scope", defaultScope, "comma-separated module-relative directories that are checked")
	dir := flags.String("dir", "", "directory to load from (default: the current one)")

	err := flags.Parse(args)
	if err != nil {
		return exitError
	}

	patterns := flags.Args()
	if len(patterns) == 0 {
		patterns = []string{"./..."}
	}

	pkgs, err := load(*dir, env, patterns, stderr)
	if err != nil {
		return exitError
	}

	cfg := config{domain: *domain, scope: strings.Split(*scope, ",")}

	if !hasDomain(pkgs, cfg.domain) {
		_, _ = fmt.Fprintf(stdout, "entityliteral OK: the module has no %s — nothing to check\n", cfg.domain)

		return exitOK
	}

	var findings []string

	for _, pkg := range pkgs {
		findings = append(findings, check(pkg, cfg)...)
	}

	if len(findings) == 0 {
		_, _ = fmt.Fprintln(
			stdout,
			"entityliteral OK: no domain type with a constructor is built by literal outside the domain",
		)

		return exitOK
	}

	slices.Sort(findings)
	_, _ = fmt.Fprintln(stderr, "domain values built by literal instead of their constructor:")

	for _, finding := range findings {
		_, _ = fmt.Fprintln(stderr, "  "+finding)
	}

	return exitFindings
}

var errLoad = errors.New("packages did not load")

// load type-checks the packages, printing every load error. Imports come from
// export data, so only the module's own packages are checked from source.
func load(dir string, env, patterns []string, stderr io.Writer) ([]*packages.Package, error) {
	pkgs, err := packages.Load(&packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles |
			packages.NeedImports | packages.NeedSyntax | packages.NeedTypes | packages.NeedTypesInfo |
			packages.NeedModule,
		Dir:        dir,
		Env:        env,
		Tests:      false,
		Context:    context.Background(),
		Logf:       nil,
		BuildFlags: nil,
		Fset:       nil,
		ParseFile:  nil,
		Overlay:    nil,
	}, patterns...)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "entityliteral: load: %v\n", err)

		return nil, werr.Wrap(errLoad)
	}

	var failed bool

	for _, pkg := range pkgs {
		for _, loadErr := range pkg.Errors {
			_, _ = fmt.Fprintf(stderr, "entityliteral: %s: %v\n", pkg.PkgPath, loadErr)

			failed = true
		}
	}

	if failed {
		return nil, werr.Wrap(errLoad)
	}

	return pkgs, nil
}

// hasDomain reports whether any loaded package sits under the domain directory.
func hasDomain(pkgs []*packages.Package, domain string) bool {
	for _, pkg := range pkgs {
		if strings.HasPrefix(relative(pkg), domain+"/") {
			return true
		}
	}

	return false
}

// relative returns the package's import path with the module path removed.
func relative(pkg *packages.Package) string {
	if pkg.Module == nil {
		return pkg.PkgPath
	}

	return strings.TrimPrefix(pkg.PkgPath, pkg.Module.Path+"/")
}

// inScope reports whether the package is one of the directories that are checked.
func inScope(pkg *packages.Package, cfg config) bool {
	path := relative(pkg)

	return slices.ContainsFunc(cfg.scope, func(dir string) bool {
		return path == dir || strings.HasPrefix(path, dir+"/")
	})
}

// check returns one finding per bypassed constructor in pkg's production files.
func check(pkg *packages.Package, cfg config) []string {
	if !inScope(pkg, cfg) {
		return nil
	}

	observed := observedTypes(pkg)

	var findings []string

	for index, file := range pkg.Syntax {
		name := pkg.CompiledGoFiles[index]
		if strings.HasSuffix(name, "_test.go") || isGenerated(file) || exempt(pkg, name) {
			continue
		}

		findings = append(findings, scan(pkg, file, cfg, observed)...)
	}

	return findings
}

// scan returns one finding per composite literal in file that builds a domain type
// by hand when it has a constructor and the package does not observe it as a fact.
func scan(pkg *packages.Package, file *ast.File, cfg config, observed map[string]bool) []string {
	var findings []string

	ast.Inspect(file, func(node ast.Node) bool {
		literal, ok := node.(*ast.CompositeLit)
		if !ok || len(literal.Elts) == 0 {
			return true
		}

		qualified, bypassed := bypass(pkg, literal, cfg)
		if bypassed && !observed[qualified] {
			position := pkg.Fset.Position(literal.Pos())
			findings = append(findings, fmt.Sprintf(
				"%s:%d: %s is built by literal; call its constructor", position.Filename, position.Line, qualified,
			))
		}

		return true
	})

	return findings
}

// exempt reports whether the file is where a literal is legitimate: the rehydration
// adapter and test support.
func exempt(pkg *packages.Package, filename string) bool {
	if pkg.Module == nil {
		return false
	}

	rel, err := filepath.Rel(pkg.Module.Dir, filename)
	if err != nil {
		return false
	}

	rel = filepath.ToSlash(rel)

	return strings.HasPrefix(rel, rehydrationDir) ||
		slices.Contains(strings.Split(rel, "/"), testSupportDir)
}

// bypass reports whether the literal builds a domain type that has a constructor,
// and names the type as it is written at a call: `invoice.Invoice`.
func bypass(pkg *packages.Package, literal *ast.CompositeLit, cfg config) (string, bool) {
	named, ok := types.Unalias(pkg.TypesInfo.TypeOf(literal)).(*types.Named)
	if !ok {
		return "", false
	}

	object := named.Origin().Obj()
	home := object.Pkg()

	if home == nil || !object.Exported() || !underDomain(pkg, home.Path(), cfg.domain) {
		return "", false
	}

	if hasConstructor(home, object) {
		return home.Name() + "." + object.Name(), true
	}

	return "", false
}

// hasConstructor reports whether the type's own package declares a constructor for
// it: New<Type> or Parse<Type>, or a bare New or Parse whose first result is the type
// or a pointer to it. A bare name is read by its result, since in a package of one
// entity it is that entity's constructor and in another it may be something else.
func hasConstructor(home *types.Package, object *types.TypeName) bool {
	for _, prefix := range constructorPrefixes {
		if _, isFunc := home.Scope().Lookup(prefix + object.Name()).(*types.Func); isFunc {
			return true
		}

		function, isFunc := home.Scope().Lookup(prefix).(*types.Func)
		if isFunc && firstResultIs(function, object) {
			return true
		}
	}

	return false
}

// firstResultIs reports whether the function's first result is the type or a pointer
// to it.
func firstResultIs(function *types.Func, object *types.TypeName) bool {
	signature, ok := function.Type().(*types.Signature)
	if !ok || signature.Results().Len() == 0 {
		return false
	}

	result := types.Unalias(signature.Results().At(0).Type())
	if pointer, isPointer := result.(*types.Pointer); isPointer {
		result = types.Unalias(pointer.Elem())
	}

	named, ok := result.(*types.Named)

	return ok && named.Origin().Obj() == object
}

// underDomain reports whether path is a package of the module's domain directory.
func underDomain(pkg *packages.Package, path, domain string) bool {
	if pkg.Module == nil {
		return false
	}

	return strings.HasPrefix(path, pkg.Module.Path+"/"+domain+"/")
}

// observedTypes returns the types the package's own comment says it observes as
// facts, written `package.Type` as a literal names them.
func observedTypes(pkg *packages.Package) map[string]bool {
	observed := map[string]bool{}

	for _, file := range pkg.Syntax {
		if file.Doc == nil {
			continue
		}

		for _, comment := range file.Doc.List {
			for _, name := range observes(comment.Text) {
				observed[name] = true
			}
		}
	}

	return observed
}

// observes returns the type names one comment line declares as observed facts:
// `entityliteral:observes a.T, b.U: reason`. A line without a reason declares none.
func observes(line string) []string {
	text := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(line, "//"), " "))

	rest, marked := strings.CutPrefix(text, observesMarker)
	if !marked {
		return nil
	}

	list, reason, found := strings.Cut(rest, ":")
	if !found || strings.TrimSpace(reason) == "" {
		return nil
	}

	var names []string

	for name := range strings.SplitSeq(list, ",") {
		names = append(names, strings.TrimSpace(name))
	}

	return names
}

// isGenerated reports whether file carries the standard generated-code header.
func isGenerated(file *ast.File) bool {
	for _, group := range file.Comments {
		if group.Pos() > file.Package {
			break
		}

		for _, comment := range group.List {
			if strings.HasPrefix(comment.Text, generatedPrefix) && strings.HasSuffix(comment.Text, generatedSuffix) {
				return true
			}
		}
	}

	return false
}
