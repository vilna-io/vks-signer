// Command nullptr is the program behind `mise run lint:nullptr`: a nullable pointer
// is never written.
//
// `null.Null[*T]` has the state `{Valid: true, Val: nil}` that nothing models, and
// a pointee that must not be copied by value, such as `*big.Int`, has a value type
// of its own. In every production file under internal/ the program reports an
// instantiation of a type or function of github.com/gokern/null (`null.Null[*T]`,
// `null.From(ptr)`) with a pointer type argument. Tests and generated files are
// not read.
//
// A module that does not import the package has nothing to check and passes.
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
	"slices"
	"strings"

	"github.com/gokern/werr/v2"
	"golang.org/x/tools/go/packages"
)

const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2

	defaultNull     = "github.com/gokern/null"
	defaultScope    = "internal"
	generatedPrefix = "// Code generated "
	generatedSuffix = " DO NOT EDIT."
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, nil))
}

// run loads the packages named by the arguments (./... when none) and returns the
// exit code: 0 when no nullable pointer is written, 1 when one is, 2 when the
// packages could not be loaded. env, when set, is the environment the loader runs
// under.
func run(args []string, stdout, stderr io.Writer, env []string) int {
	flags := flag.NewFlagSet("nullptr", flag.ContinueOnError)
	flags.SetOutput(stderr)

	nullPath := flags.String("null", defaultNull, "import path of the nullable-value container")
	scope := flags.String("scope", defaultScope, "module-relative directory that is checked")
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

	if !importsNull(pkgs, *nullPath) {
		_, _ = fmt.Fprintf(stdout, "nullptr OK: the module does not import %s — nothing to check\n", *nullPath)

		return exitOK
	}

	var findings []string

	for _, pkg := range pkgs {
		if inScope(pkg, *scope) {
			findings = append(findings, check(pkg, *nullPath)...)
		}
	}

	if len(findings) == 0 {
		_, _ = fmt.Fprintln(stdout, "nullptr OK: no null.Null of a pointer")

		return exitOK
	}

	slices.Sort(findings)
	_, _ = fmt.Fprintln(stderr, "nullable pointers:")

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
		_, _ = fmt.Fprintf(stderr, "nullptr: load: %v\n", err)

		return nil, werr.Wrap(errLoad)
	}

	var failed bool

	for _, pkg := range pkgs {
		for _, loadErr := range pkg.Errors {
			_, _ = fmt.Fprintf(stderr, "nullptr: %s: %v\n", pkg.PkgPath, loadErr)

			failed = true
		}
	}

	if failed {
		return nil, werr.Wrap(errLoad)
	}

	return pkgs, nil
}

// importsNull reports whether any loaded package imports the container directly.
func importsNull(pkgs []*packages.Package, nullPath string) bool {
	for _, pkg := range pkgs {
		if _, ok := pkg.Imports[nullPath]; ok {
			return true
		}
	}

	return false
}

// inScope reports whether the package lies under the checked directory.
func inScope(pkg *packages.Package, scope string) bool {
	path := pkg.PkgPath
	if pkg.Module != nil {
		path = strings.TrimPrefix(path, pkg.Module.Path+"/")
	}

	return path == scope || strings.HasPrefix(path, scope+"/")
}

// check returns one finding per instantiation of the container with a pointer in
// pkg's production files.
func check(pkg *packages.Package, nullPath string) []string {
	skipped := skippedFiles(pkg)

	var findings []string

	for ident, instance := range pkg.TypesInfo.Instances {
		object := pkg.TypesInfo.Uses[ident]
		if object == nil || object.Pkg() == nil || object.Pkg().Path() != nullPath {
			continue
		}

		position := pkg.Fset.Position(ident.Pos())
		if skipped[position.Filename] || !hasPointerArgument(instance.TypeArgs) {
			continue
		}

		findings = append(findings, fmt.Sprintf(
			"%s:%d: %s", position.Filename, position.Line, types.TypeString(instance.Type, types.RelativeTo(pkg.Types)),
		))
	}

	return findings
}

// skippedFiles returns the package's test and generated files.
func skippedFiles(pkg *packages.Package) map[string]bool {
	skipped := map[string]bool{}

	for index, file := range pkg.Syntax {
		name := pkg.CompiledGoFiles[index]
		if strings.HasSuffix(name, "_test.go") || isGenerated(file) {
			skipped[name] = true
		}
	}

	return skipped
}

// hasPointerArgument reports whether any type argument is a pointer type.
func hasPointerArgument(args *types.TypeList) bool {
	for argument := range args.Types() {
		if _, isPointer := types.Unalias(argument).(*types.Pointer); isPointer {
			return true
		}
	}

	return false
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
