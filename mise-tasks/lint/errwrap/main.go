// Command errwrap is the program behind `mise run lint:errwrap`: a public error
// is never returned bare.
//
// wrapcheck sees calls and not variables, so it flags a bare return of an error
// that came out of another package's function but never one of a package-level
// sentinel. This check closes that half. In every production file of the module
// it reports a return whose operand is
//
//   - a value whose static type is *errorz.Error — a sentinel such as
//     `return errorz.InvoiceNotFound` — or
//   - a call of the WithParam or WithParams method of *errorz.Error — the
//     sentinel with its parameters, `return errorz.X.WithParam(k, v)` —
//
// where errorz is the public-error core, github.com/gokern/errorz. Wrapped by
// werr.Wrap, Wrapf, Wrap2 or Wrap3 the operand is a call of another function
// and passes. Tests and generated files are not read: a test double may return
// a sentinel as it likes.
//
// A return that is wrapped by its caller on purpose, as a callback handed to a
// library that wraps what it receives, is accepted when a comment on one of the
// statement's lines says why: `// errwrap:allow <reason>`. The reason is required; a bare
// marker is still a finding.
//
// What it does not see, by design: an error held in a variable of type error
// (`err := errorz.X.WithParam(k, v); return err`), a package-level variable
// declared as error, and a bare return of a named result. The check reads the
// operand of a return, not the flow into it; wrapcheck and review cover the rest.
//
// A module that does not import the core has nothing to check and passes.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/token"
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

	defaultCore = "github.com/gokern/errorz"
	allowMarker = "errwrap:allow"
)

// paramMethods are the methods of *errorz.Error that return the sentinel with
// its parameters attached.
//
//nolint:gochecknoglobals // a fixed lookup table, not mutable state
var paramMethods = []string{"WithParam", "WithParams"}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, nil))
}

// run loads the packages named by the arguments (./... when none) and returns
// the exit code: 0 when no public error is returned bare, 1 when one is, 2 when
// the packages could not be loaded. env, when set, is the environment the
// loader runs under.
func run(args []string, stdout, stderr io.Writer, env []string) int {
	flags := flag.NewFlagSet("errwrap", flag.ContinueOnError)
	flags.SetOutput(stderr)

	core := flags.String("errorz", defaultCore, "import path of the public-error core")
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

	if !importsCore(pkgs, *core) {
		_, _ = fmt.Fprintf(stdout, "errwrap OK: the module does not import %s — nothing to check\n", *core)

		return exitOK
	}

	var findings []string

	for _, pkg := range pkgs {
		if pkg.PkgPath == *core {
			continue // the core returns its own definitions by construction
		}

		findings = append(findings, check(pkg, *core)...)
	}

	if len(findings) == 0 {
		_, _ = fmt.Fprintln(stdout, "errwrap OK: no public error is returned bare")

		return exitOK
	}

	slices.Sort(findings)
	_, _ = fmt.Fprintln(stderr, "public errors returned bare (wrap with werr.Wrap):")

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
			packages.NeedImports | packages.NeedSyntax | packages.NeedTypes | packages.NeedTypesInfo,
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
		_, _ = fmt.Fprintf(stderr, "errwrap: load: %v\n", err)

		return nil, werr.Wrap(errLoad)
	}

	var failed bool

	for _, pkg := range pkgs {
		for _, loadErr := range pkg.Errors {
			_, _ = fmt.Fprintf(stderr, "errwrap: %s: %v\n", pkg.PkgPath, loadErr)

			failed = true
		}
	}

	if failed {
		return nil, werr.Wrap(errLoad)
	}

	return pkgs, nil
}

// importsCore reports whether any loaded package imports the core directly.
func importsCore(pkgs []*packages.Package, core string) bool {
	for _, pkg := range pkgs {
		if _, ok := pkg.Imports[core]; ok {
			return true
		}
	}

	return false
}

// check returns one finding per bare public-error return in pkg's production
// files.
func check(pkg *packages.Package, core string) []string {
	var findings []string

	for index, file := range pkg.Syntax {
		name := pkg.CompiledGoFiles[index]
		if strings.HasSuffix(name, "_test.go") || isGenerated(file) {
			continue
		}

		scan := &scanner{
			pkg: pkg, core: core, allowed: allowedLines(pkg.Fset, file),
			signatures: nil, findings: nil,
		}
		ast.Inspect(file, scan.visit)

		findings = append(findings, scan.findings...)
	}

	return findings
}

// scanner walks one file, keeping the signature of the function it is in so a
// return can be read against the type the function declares.
type scanner struct {
	pkg        *packages.Package
	core       string
	allowed    map[int]bool
	signatures []*types.Signature
	findings   []string
}

func (s *scanner) visit(node ast.Node) bool {
	switch typed := node.(type) {
	case *ast.FuncDecl:
		s.descend(signatureOf(s.pkg.TypesInfo.Defs[typed.Name]), typed.Body)

		return false
	case *ast.FuncLit:
		s.descend(signatureOf(s.pkg.TypesInfo.TypeOf(typed)), typed.Body)

		return false
	case *ast.ReturnStmt:
		s.findings = append(s.findings, s.checkReturn(typed)...)

		return true
	default:
		return true
	}
}

// descend scans a function body under the function's own signature.
func (s *scanner) descend(signature *types.Signature, body *ast.BlockStmt) {
	if body == nil {
		return
	}

	s.signatures = append(s.signatures, signature)
	ast.Inspect(body, s.visit)
	s.signatures = s.signatures[:len(s.signatures)-1]
}

// signatureOf returns the signature of a function object or function type, or
// nil for anything else.
func signatureOf(subject any) *types.Signature {
	switch typed := subject.(type) {
	case *types.Func:
		signature, _ := typed.Type().(*types.Signature) //nolint:revive // nil is the answer for a non-signature

		return signature
	case *types.Signature:
		return typed
	default:
		return nil
	}
}

// checkReturn reports the operands of one return statement that hand a public
// error back as an error. A constructor that returns the *errorz.Error it
// declares returns a definition, not an error value, and is not a finding.
func (s *scanner) checkReturn(ret *ast.ReturnStmt) []string {
	position := s.pkg.Fset.Position(ret.Pos())

	for line := position.Line; line <= s.pkg.Fset.Position(ret.End()).Line; line++ {
		if s.allowed[line] {
			return nil
		}
	}

	var current *types.Signature
	if len(s.signatures) > 0 {
		current = s.signatures[len(s.signatures)-1]
	}

	var findings []string

	for index, result := range ret.Results {
		if !bareSentinel(s.pkg.TypesInfo, result, s.core) {
			continue
		}

		if declaresCoreError(current, index, len(ret.Results), s.core) {
			continue
		}

		findings = append(
			findings,
			fmt.Sprintf("%s:%d: %s", position.Filename, position.Line, types.ExprString(result)),
		)
	}

	return findings
}

// declaresCoreError reports whether result index of the function is declared as
// *errorz.Error itself rather than as an interface such as error.
func declaresCoreError(signature *types.Signature, index, count int, core string) bool {
	if signature == nil || signature.Results().Len() != count {
		return false
	}

	return isCoreError(signature.Results().At(index).Type(), core)
}

// bareSentinel reports whether expr is a *errorz.Error value — a variable, or
// a call that returns one — or the result of one of its parameter methods.
func bareSentinel(info *types.Info, expr ast.Expr, core string) bool {
	operand := ast.Unparen(expr)

	if call, ok := operand.(*ast.CallExpr); ok && paramCall(info, call, core) {
		return true
	}

	return isCoreError(info.TypeOf(operand), core)
}

// paramCall reports whether call is x.WithParam(...) or x.WithParams(...) on a
// *errorz.Error.
func paramCall(info *types.Info, call *ast.CallExpr, core string) bool {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || !slices.Contains(paramMethods, selector.Sel.Name) {
		return false
	}

	return isCoreError(info.TypeOf(selector.X), core)
}

// isCoreError reports whether typ is *Error of the core package. A type alias of
// it resolves to the same named type, so a service's own `type Error =
// errorz.Error` is caught.
func isCoreError(typ types.Type, core string) bool {
	pointer, ok := types.Unalias(typ).(*types.Pointer)
	if !ok {
		return false
	}

	named, ok := types.Unalias(pointer.Elem()).(*types.Named)
	if !ok {
		return false
	}

	object := named.Obj()

	return object.Pkg() != nil && object.Pkg().Path() == core && object.Name() == "Error"
}

// isGenerated reports whether file carries the standard generated-code header.
func isGenerated(file *ast.File) bool {
	for _, group := range file.Comments {
		if group.Pos() > file.Package {
			break
		}

		for _, comment := range group.List {
			if strings.HasPrefix(comment.Text, "// Code generated ") &&
				strings.HasSuffix(comment.Text, " DO NOT EDIT.") {
				return true
			}
		}
	}

	return false
}

// allowedLines returns the lines of file whose comment is a marker with a
// reason.
func allowedLines(fset *token.FileSet, file *ast.File) map[int]bool {
	lines := map[int]bool{}

	for _, group := range file.Comments {
		for _, comment := range group.List {
			// The marker may follow another directive on the same comment
			// (`//nolint:wrapcheck // errwrap:allow <reason>`).
			_, reason, found := strings.Cut(comment.Text, allowMarker)
			if !found || strings.TrimSpace(reason) == "" {
				continue
			}

			lines[fset.Position(comment.Pos()).Line] = true
		}
	}

	return lines
}
