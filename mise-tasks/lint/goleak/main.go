// Command goleak is the program behind `mise run lint:goleak`: every package
// directory with test files must carry the goroutine-leak barrier.
//
// The check reads syntax, not text, and accepts only a canonical TestMain. A
// directory passes when one of its test files declares func TestMain(m
// *testing.M) whose last statement is a call to goleak.VerifyTestMain(m, ...)
// or testinfra.Main(m, ...), with TestMain's parameter as the first argument
// and the package qualifier bound to the import it names, and when no
// statement before that call, at any depth, names m, returns from TestMain,
// or names os.Exit, runtime.Goexit, log.Fatal*, log.Panic* or panic, called
// or taken as a value. The barrier is what runs the tests, so nothing before
// it needs m. goleak.VerifyTestMain is accepted only without options: the
// race detector's exit sleep is dropped on the strength of this barrier
//, and an Ignore* option exempts goroutines from it. A comment, a string, a helper that is not TestMain, a closure,
// a call under a branch, a barrier followed by more code, or a call handed
// another *testing.M does not count.
//
// One residual is out of reach and out of scope: a helper called before the
// barrier that exits the process itself. Without m it cannot run a test, so
// the process ends with no test run and nothing for a leak barrier to guard;
// catching a run that executed no tests is a test-count check, a different
// gate. A package-scope alias such as `var exit = os.Exit`, called before the
// barrier, is parked on the same side: the check reads TestMain alone and
// guards against honest mistakes, and that form is contrived.
//
// It walks the module the way `go list ./...` does (vendor/, testdata/,
// directories starting with "." or "_", and nested modules are skipped) and
// reads only the test files `go test` would compile on this platform: build
// constraints and GOOS/GOARCH file name suffixes are matched through
// go/build. Standard library only, so `go run` builds it from the build cache.
package main

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"
)

const (
	exitOK      = 0
	exitMissing = 1
	exitError   = 2

	goleakPath    = "go.uber.org/goleak"
	testinfraName = "testinfra"
	testingPath   = "testing"
	osPath        = "os"
	logPath       = "log"
	runtimePath   = "runtime"

	reasonNoTestMain = "no func TestMain(m *testing.M) in its test files"
	reasonNoBarrier  = "TestMain does not end with a call to goleak.VerifyTestMain(m, ...) or testinfra.Main(m, ...)"
	reasonIgnores    = "goleak.VerifyTestMain is given options: an option can exempt a goroutine from the barrier " +
		"(goleak.Ignore*, goleak.Cleanup), and the race detector's exit sleep is dropped only where none is exempt"
	reasonEarlyExit = "TestMain can run the tests or leave before its barrier (a use of m, return, " +
		"os.Exit, runtime.Goexit, log.Fatal*, log.Panic* or panic before the last statement)"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run checks every root (the current directory when none is given) and
// returns the process exit code: 0 when every test package carries the
// barrier, 1 when one does not, 2 when a directory could not be read or a
// test file could not be parsed.
func run(args []string, stdout, stderr io.Writer) int {
	roots := args
	if len(roots) == 0 {
		roots = []string{"."}
	}

	code := exitOK

	for _, root := range roots {
		missing, err := checkRoot(os.DirFS(root))
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "lint:goleak: %s: %v\n", root, err)

			return exitError
		}

		for _, line := range missing {
			_, _ = fmt.Fprintf(stdout, "missing goleak barrier: %s\n", path.Join(root, line))
			code = exitMissing
		}
	}

	return code
}

// checkRoot returns one "<dir>: <reason>" line for every test package under
// fsys that lacks the barrier.
func checkRoot(fsys fs.FS) ([]string, error) {
	packages, err := testPackages(fsys, buildContext(fsys))
	if err != nil {
		return nil, err
	}

	var missing []string

	for _, pkg := range packages {
		reason, checkErr := checkFiles(fsys, pkg.files)
		if checkErr != nil {
			return nil, checkErr
		}

		if reason != "" {
			missing = append(missing, pkg.dir+": "+reason)
		}
	}

	return missing, nil
}

// buildContext is the host's default build context, as `go test` without -tags
// sees it, reading files through fsys.
func buildContext(fsys fs.FS) *build.Context {
	ctxt := build.Default
	ctxt.JoinPath = path.Join
	ctxt.OpenFile = func(name string) (io.ReadCloser, error) {
		return fsys.Open(name)
	}

	return &ctxt
}

// testPackage is a directory and the test files in it that `go test` would
// compile on this platform.
type testPackage struct {
	dir   string
	files []string
}

// testPackages returns every directory in fsys, in lexical order, that holds
// at least one _test.go file `go test` would compile for the host's GOOS and
// GOARCH with no extra tags. Each directory is read once.
func testPackages(fsys fs.FS, ctxt *build.Context) ([]testPackage, error) {
	var packages []testPackage

	var walk func(dir string) error

	walk = func(dir string) error {
		pkg, subdirs, err := readDir(fsys, ctxt, dir)
		if err != nil {
			return err
		}

		if len(pkg.files) > 0 {
			packages = append(packages, pkg)
		}

		for _, sub := range subdirs {
			err = walk(sub)
			if err != nil {
				return err
			}
		}

		return nil
	}

	err := walk(".")
	if err != nil {
		return nil, err
	}

	return packages, nil
}

// readDir reads dir once and returns its compiled test files and the
// subdirectories to descend into.
func readDir(fsys fs.FS, ctxt *build.Context, dir string) (testPackage, []string, error) {
	pkg := testPackage{dir: dir, files: nil}

	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return pkg, nil, &fs.PathError{Op: "read", Path: dir, Err: err}
	}

	var subdirs []string

	for _, entry := range entries {
		name := path.Join(dir, entry.Name())

		if entry.IsDir() {
			subdirs = appendWalked(fsys, subdirs, name)

			continue
		}

		compiled, matchErr := isCompiledTest(ctxt, dir, entry.Name())
		if matchErr != nil {
			return pkg, nil, &fs.PathError{Op: "match", Path: name, Err: matchErr}
		}

		if compiled {
			pkg.files = append(pkg.files, name)
		}
	}

	return pkg, subdirs, nil
}

// isCompiledTest reports whether base in dir is a test file `go test` compiles
// under ctxt: its name, a //go:build line and a GOOS/GOARCH suffix all agree.
func isCompiledTest(ctxt *build.Context, dir, base string) (bool, error) {
	if !strings.HasSuffix(base, "_test.go") {
		return false, nil
	}

	return ctxt.MatchFile(dir, base) //nolint:wrapcheck // readDir wraps it with the file's path
}

// appendWalked appends dir to subdirs unless `./...` would not descend into it.
func appendWalked(fsys fs.FS, subdirs []string, dir string) []string {
	if skipDir(fsys, dir) {
		return subdirs
	}

	return append(subdirs, dir)
}

// skipDir mirrors the directories `./...` does not descend into.
func skipDir(fsys fs.FS, dir string) bool {
	base := path.Base(dir)
	if base == "vendor" || base == "testdata" || strings.HasPrefix(base, ".") || strings.HasPrefix(base, "_") {
		return true
	}

	_, err := fs.Stat(fsys, path.Join(dir, "go.mod"))

	return err == nil
}

// verdict is what one test file says about its package's barrier, ordered
// from least to most satisfied.
type verdict int

const (
	noTestMain        verdict = iota // the file declares no TestMain
	noBarrier                        // TestMain does not end with the barrier
	ignoresGoroutines                // TestMain ends with goleak.VerifyTestMain given options
	earlyExit                        // TestMain ends with the barrier but can run or leave before it
	hasBarrier                       // TestMain is canonical
)

// reason is what a package reports when v is the best verdict among its files.
func (v verdict) reason() string {
	if v == hasBarrier {
		return ""
	}

	if v == earlyExit {
		return reasonEarlyExit
	}

	if v == ignoresGoroutines {
		return reasonIgnores
	}

	if v == noBarrier {
		return reasonNoBarrier
	}

	return reasonNoTestMain
}

// checkFiles returns an empty reason when one of files declares a canonical
// TestMain, and otherwise the reason the package does not pass.
func checkFiles(fsys fs.FS, files []string) (string, error) {
	fset := token.NewFileSet()
	best := noTestMain

	for _, name := range files {
		file, err := parseFile(fsys, fset, name)
		if err != nil {
			return "", err
		}

		best = max(best, fileVerdict(file))
	}

	return best.reason(), nil
}

func parseFile(fsys fs.FS, fset *token.FileSet, name string) (*ast.File, error) {
	src, err := fs.ReadFile(fsys, name)
	if err != nil {
		return nil, &fs.PathError{Op: "read", Path: name, Err: err}
	}

	file, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, &fs.PathError{Op: "parse", Path: name, Err: err}
	}

	return file, nil
}

// fileVerdict reads the TestMain file declares, if any.
func fileVerdict(file *ast.File) verdict {
	imports := importNames(file)
	result := noTestMain

	for _, decl := range file.Decls {
		fn, param := mainFunc(decl, imports[testingPath])
		if fn == nil {
			continue
		}

		result = max(result, bodyVerdict(fn.Body.List, imports, param))
	}

	return result
}

// bodyVerdict judges a TestMain body: the barrier must be its last statement,
// and nothing before it may run the tests or leave the function.
func bodyVerdict(body []ast.Stmt, imports map[string]string, param string) verdict {
	if len(body) == 0 || !isBarrier(body[len(body)-1], imports, param) {
		return noBarrier
	}

	for _, stmt := range body[:len(body)-1] {
		if escapes(stmt, imports, param, false) {
			return earlyExit
		}
	}

	if hasOptions(body[len(body)-1], imports) {
		return ignoresGoroutines
	}

	return hasBarrier
}

// hasOptions reports whether the barrier statement is goleak.VerifyTestMain with
// anything after the *testing.M. Its options are goleak.Ignore* and
// goleak.Cleanup, which let a goroutine outlive the tests unseen; the barrier's
// promise, that none does, is what other tasks rely on. testinfra.Main's further
// arguments are providers, not options, and are not read.
func hasOptions(stmt ast.Stmt, imports map[string]string) bool {
	call, isCall := stmt.(*ast.ExprStmt).X.(*ast.CallExpr)
	if !isCall {
		return false
	}

	return len(call.Args) > 1 && isQualified(call.Fun, imports[goleakPath], "VerifyTestMain")
}

// escapes reports whether node, at any depth, names param, returns from
// TestMain, or names something that ends the goroutine or the process:
// os.Exit, runtime.Goexit, log.Fatal*, log.Panic* or the panic builtin. A
// name counts whether it is called or only taken as a value, so aliasing
// os.Exit into a variable does not hide it. param counts because the barrier
// is what runs the tests: nothing before it needs the *testing.M, and a
// statement that has it can run the tests or exit with their result. A return
// inside a function literal leaves only the literal, so inLiteral turns
// returns off; everything else inside one still counts.
func escapes(node ast.Node, imports map[string]string, param string, inLiteral bool) bool {
	found := false

	ast.Inspect(node, func(child ast.Node) bool {
		if found || child == nil {
			return false
		}

		switch typed := child.(type) {
		case *ast.FuncLit:
			found = escapes(typed.Body, imports, param, true)

			return false
		case *ast.ReturnStmt:
			found = !inLiteral
		case *ast.SelectorExpr:
			// The selected name is a field or a package member, never the
			// builtin or param, so only the qualifier is inspected further.
			found = isTerminatingName(typed, imports) || escapes(typed.X, imports, param, inLiteral)

			return false
		case *ast.Ident:
			found = typed.Name == "panic" || typed.Name == param
		default:
		}

		return !found
	})

	return found
}

// isTerminatingName reports whether selector names os.Exit, runtime.Goexit,
// or one of log.Fatal, log.Fatalf, log.Fatalln, log.Panic, log.Panicf and
// log.Panicln.
func isTerminatingName(selector *ast.SelectorExpr, imports map[string]string) bool {
	logName := imports[logPath]

	switch {
	case isQualified(selector, imports[osPath], "Exit"), isQualified(selector, imports[runtimePath], "Goexit"):
		return true
	case logName == "":
		return false
	default:
		return isQualified(selector, logName, selector.Sel.Name) &&
			(strings.HasPrefix(selector.Sel.Name, "Fatal") || strings.HasPrefix(selector.Sel.Name, "Panic"))
	}
}

// importNames maps each import path in file to the name it is referred to by.
// Blank and dot imports are left out: neither can qualify a call.
func importNames(file *ast.File) map[string]string {
	names := make(map[string]string, len(file.Imports))

	for _, spec := range file.Imports {
		importPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}

		switch {
		case spec.Name == nil:
			names[importPath] = path.Base(importPath)
		case spec.Name.Name != "_" && spec.Name.Name != ".":
			names[importPath] = spec.Name.Name
		default:
		}
	}

	return names
}

// mainFunc returns decl and its parameter name when decl is the go command's
// TestMain: a function, not a method, with one named *testing.M parameter and
// a body; nil otherwise. testingName is what the file calls the testing
// package, empty when the file does not import it.
func mainFunc(decl ast.Decl, testingName string) (*ast.FuncDecl, string) {
	fn, isFunc := decl.(*ast.FuncDecl)
	if !isFunc || fn.Recv != nil || fn.Name.Name != "TestMain" || fn.Body == nil || testingName == "" {
		return nil, ""
	}

	param := testingMParam(fn.Type.Params, testingName)
	if param == "" {
		return nil, ""
	}

	return fn, param
}

// testingMParam returns the name of the one parameter in params when it is a
// named *testing.M, and "" otherwise.
func testingMParam(params *ast.FieldList, testingName string) string {
	if len(params.List) != 1 || len(params.List[0].Names) != 1 || params.List[0].Names[0].Name == "_" {
		return ""
	}

	star, isPointer := params.List[0].Type.(*ast.StarExpr)
	if !isPointer || !isQualified(star.X, testingName, "M") {
		return ""
	}

	return params.List[0].Names[0].Name
}

// isBarrier reports whether stmt is a call to one of the two barriers whose
// first argument is param.
func isBarrier(stmt ast.Stmt, imports map[string]string, param string) bool {
	expr, isExpr := stmt.(*ast.ExprStmt)
	if !isExpr {
		return false
	}

	call, isCall := expr.X.(*ast.CallExpr)
	if !isCall || len(call.Args) == 0 {
		return false
	}

	arg, isIdent := call.Args[0].(*ast.Ident)
	if !isIdent || arg.Name != param {
		return false
	}

	return isBarrierFunc(call.Fun, imports)
}

// isBarrierFunc reports whether fun names goleak.VerifyTestMain or
// testinfra.Main through the name this file imported the package under. The
// testinfra package is matched by its last path element, so a harness owned by the
// repository itself, or by any organization's shared toolkit, passes unchanged.
func isBarrierFunc(fun ast.Expr, imports map[string]string) bool {
	if isQualified(fun, imports[goleakPath], "VerifyTestMain") {
		return true
	}

	for importPath, name := range imports {
		if path.Base(importPath) == testinfraName && isQualified(fun, name, "Main") {
			return true
		}
	}

	return false
}

// isQualified reports whether expr is the selector pkg.sel. An empty pkg, a
// package the file does not import, never matches.
func isQualified(expr ast.Expr, pkg, sel string) bool {
	selector, isSelector := expr.(*ast.SelectorExpr)
	if pkg == "" || !isSelector || selector.Sel.Name != sel {
		return false
	}

	ident, isIdent := selector.X.(*ast.Ident)

	return isIdent && ident.Name == pkg
}
