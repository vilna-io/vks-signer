// Command handlers is the program behind `mise run lint:handlers`: the HTTP
// handlers of a service are one decode, one application call and one encode,
// and every contract operation has exactly one handler test
// (transport-testing.md R1, R2; http-middleware.md R8).
//
// For each handlers directory named on the command line
// (internal/transport/api/handlers by default; a service that serves two
// contract versions names both) it reports
//
//   - coverage: an operation of the generated Handler interface with no
//     TestHandler_<Operation>, and a test naming an operation the contract no
//     longer has;
//   - a handler method that makes a second application call: two selector calls
//     on fields of its own receiver (`h.invoices.Create(...)`,
//     `h.products.Find(...)`). The first call is the use case; a second is
//     composition that belongs in the application layer, where it can be one
//     transaction and one error classification;
//   - a composite literal that names at least one field of an application type
//     (a type declared under internal/app: a DTO is built in decode) or of a
//     generated wire type (a type of the generated oas package: a projection is
//     built in encode). An empty literal is a zero value, which `&oas.X{}` for a
//     no-content answer is, and is not read.
//
// A TestHandler_ function anywhere outside the handlers packages is also a
// finding: the prefix is reserved to the handler sets. A service with no
// handlers directory has nothing to check and passes.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/gokern/werr/v2"
	"golang.org/x/tools/go/packages"
)

const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2

	defaultHandlersDir = "internal/transport/api/handlers"
	handlerTestPrefix  = "TestHandler_"
	errorHook          = "NewError"
	appSegment         = "/internal/app/"
	generatedPrefix    = "// Code generated "
	generatedSuffix    = " DO NOT EDIT."
	secondCall         = 2
)

// handlersDirPattern is where a TestHandler_ test may live: the handlers
// package of an api or grpc surface, per contract version.
var handlersDirPattern = regexp.MustCompile(`^internal/transport/(api|grpc)(/v[0-9]+)?/handlers/`)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, nil))
}

// run checks the handlers directories named by the arguments and returns the
// exit code: 0 when every rule holds, 1 on findings, 2 when the packages could
// not be loaded. env, when set, is the environment the loader runs under.
func run(args []string, stdout, stderr io.Writer, env []string) int {
	flags := flag.NewFlagSet("handlers", flag.ContinueOnError)
	flags.SetOutput(stderr)

	root := flags.String("dir", ".", "module root the handlers directories are relative to")

	err := flags.Parse(args)
	if err != nil {
		return exitError
	}

	findings, checked, ok := checkAll(*root, flags.Args(), env, stderr)
	if !ok {
		return exitError
	}

	findings = append(findings, stray(*root)...)

	if len(findings) == 0 {
		if checked == 0 {
			_, _ = fmt.Fprintf(stdout, "handlers OK: no %s — nothing to check\n", defaultHandlersDir)
		} else {
			_, _ = fmt.Fprintln(
				stdout,
				"handlers OK: one test per operation, one application call per handler, no literal of a DTO or a wire type",
			)
		}

		return exitOK
	}

	slices.Sort(findings)
	_, _ = fmt.Fprintln(stderr, "handler findings (transport-testing.md R1, R2):")

	for _, finding := range findings {
		_, _ = fmt.Fprintln(stderr, "  "+finding)
	}

	return exitFindings
}

// checkAll checks each named directory (the default one when none is named, and
// then only if it exists) and returns the findings and how many were checked;
// false means a directory could not be read or loaded.
func checkAll(root string, named []string, env []string, stderr io.Writer) ([]string, int, bool) {
	dirs := named
	if len(dirs) == 0 {
		dirs = []string{defaultHandlersDir}
	}

	var findings []string

	checked := 0

	for _, dir := range dirs {
		_, statErr := os.Stat(filepath.Join(root, dir))
		if statErr != nil && len(named) == 0 {
			continue // the default directory: a service without HTTP handlers has nothing to check
		}

		if statErr != nil {
			_, _ = fmt.Fprintf(stderr, "handlers: no %s\n", dir)

			return nil, 0, false
		}

		dirFindings, ok := checkDir(root, dir, env, stderr)
		if !ok {
			return nil, 0, false
		}

		findings = append(findings, dirFindings...)
		checked++
	}

	return findings, checked, true
}

var errLoad = errors.New("packages did not load")

// load type-checks the handlers package of dir, printing every load error.
// Imports come from export data, so only the handlers package is read from
// source.
func load(root, dir string, env []string, stderr io.Writer) (*packages.Package, error) {
	pkgs, err := packages.Load(&packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles |
			packages.NeedImports | packages.NeedSyntax | packages.NeedTypes | packages.NeedTypesInfo |
			packages.NeedModule,
		Dir:        root,
		Env:        env,
		Tests:      false,
		Context:    context.Background(),
		Logf:       nil,
		BuildFlags: nil,
		Fset:       nil,
		ParseFile:  nil,
		Overlay:    nil,
	}, "./"+filepath.ToSlash(dir))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "handlers: load: %v\n", err)

		return nil, werr.Wrap(errLoad)
	}

	var failed bool

	for _, pkg := range pkgs {
		for _, loadErr := range pkg.Errors {
			_, _ = fmt.Fprintf(stderr, "handlers: %s: %v\n", pkg.PkgPath, loadErr)

			failed = true
		}
	}

	if failed || len(pkgs) != 1 {
		if !failed {
			_, _ = fmt.Fprintf(stderr, "handlers: %s is not one package\n", dir)
		}

		return nil, werr.Wrap(errLoad)
	}

	return pkgs[0], nil
}

// checkDir returns the findings of one handlers directory; false means its
// package could not be loaded or has no generated package to read operations
// from.
func checkDir(root, dir string, env []string, stderr io.Writer) ([]string, bool) {
	pkg, err := load(root, dir, env, stderr)
	if err != nil {
		return nil, false
	}

	oas := generatedPackage(pkg)
	if oas == nil {
		_, _ = fmt.Fprintf(stderr, "handlers: %s imports no generated oas package\n", dir)

		return nil, false
	}

	operations := operationsOf(oas)
	if len(operations) == 0 {
		_, _ = fmt.Fprintf(stderr, "handlers: %s declares no Handler interface — is it ogen-generated?\n", oas.Path())

		return nil, false
	}

	findings := coverage(root, dir, operations)

	for index, file := range pkg.Syntax {
		name := pkg.CompiledGoFiles[index]
		if strings.HasSuffix(name, "_test.go") || isGenerated(file) {
			continue
		}

		findings = append(findings, scanFile(pkg, file, oas)...)
	}

	return findings, true
}

// generatedPackage returns the generated contract package the handlers import:
// the import whose path ends in /oas, the convention the contract module's
// generator follows.
func generatedPackage(pkg *packages.Package) *types.Package {
	for _, imported := range pkg.Types.Imports() {
		if strings.HasSuffix(imported.Path(), "/oas") {
			return imported
		}
	}

	return nil
}

// operationsOf returns the contract's operations: the methods of the generated
// Handler interface, less NewError, the error hook, which answers no request of
// its own and has no response type.
func operationsOf(oas *types.Package) []string {
	object, ok := oas.Scope().Lookup("Handler").(*types.TypeName)
	if !ok {
		return nil
	}

	handler, ok := object.Type().Underlying().(*types.Interface)
	if !ok {
		return nil
	}

	var operations []string

	for method := range handler.Methods() {
		if method.Name() != errorHook {
			operations = append(operations, method.Name())
		}
	}

	slices.Sort(operations)

	return operations
}

// coverage compares the operations with the TestHandler_ names of dir's test
// files, in both directions. A second test for one operation would be a
// redeclared function, which the compiler refuses before this runs.
func coverage(root, dir string, operations []string) []string {
	tests, err := testsIn(filepath.Join(root, dir))
	if err != nil {
		return []string{fmt.Sprintf("%s: %v", dir, err)}
	}

	var findings []string

	for _, operation := range operations {
		if !tests[operation] {
			findings = append(findings, fmt.Sprintf(
				"%s: operation %s has no %s%s", dir, operation, handlerTestPrefix, operation,
			))
		}
	}

	for name := range tests {
		if !slices.Contains(operations, name) {
			findings = append(findings, fmt.Sprintf(
				"%s: %s%s names no operation — renamed or removed from the contract", dir, handlerTestPrefix, name,
			))
		}
	}

	return findings
}

// testsIn returns the operation names the TestHandler_ functions of a
// directory's test files declare.
func testsIn(dir string) (map[string]bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, werr.Wrap(err)
	}

	tests := map[string]bool{}

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}

		for _, name := range handlerTests(filepath.Join(dir, entry.Name())) {
			tests[strings.TrimPrefix(name, handlerTestPrefix)] = true
		}
	}

	return tests, nil
}

// handlerTests returns the names of the package-level TestHandler_ functions
// declared in one test file. It reads the syntax, so a string that spells such a
// declaration (a fixture, an example) is not one; a file that does not parse
// declares none, and the compiler is the one to say why.
func handlerTests(path string) []string {
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		return nil
	}

	var names []string

	for _, declaration := range file.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if ok && function.Recv == nil && strings.HasPrefix(function.Name.Name, handlerTestPrefix) {
			names = append(names, function.Name.Name)
		}
	}

	return names
}

// stray returns a finding for every TestHandler_ function outside a handlers
// package: the prefix would be read as an operation's test, or hide one that is
// missing.
func stray(root string) []string {
	var findings []string

	// A walk error only ends the scan early; the compiler reports unreadable trees.
	_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return filepath.SkipDir
		case entry.IsDir():
			return skipDir(root, path, entry.Name())
		case !strings.HasSuffix(entry.Name(), "_test.go"):
			return nil
		}

		rel, relErr := filepath.Rel(root, path)
		if relErr == nil && !handlersDirPattern.MatchString(filepath.ToSlash(rel)) && len(handlerTests(path)) > 0 {
			findings = append(findings, filepath.ToSlash(rel)+
				": TestHandler_ is reserved to the handlers packages under internal/transport")
		}

		return nil
	})

	return findings
}

// skipDir says whether the walk leaves a directory unread: vendored code,
// fixtures and hidden directories are not the module's tests.
func skipDir(root, path, name string) error {
	if path != root && (name == "vendor" || name == "testdata" || strings.HasPrefix(name, ".")) {
		return filepath.SkipDir
	}

	return nil
}

// scanFile returns the findings of one production file: a second application
// call in a method, and a literal that belongs in decode or encode.
func scanFile(pkg *packages.Package, file *ast.File, oas *types.Package) []string {
	var findings []string

	for _, declaration := range file.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if !ok || function.Body == nil {
			continue
		}

		findings = append(findings, applicationCalls(pkg, function)...)
	}

	ast.Inspect(file, func(node ast.Node) bool {
		literal, ok := node.(*ast.CompositeLit)
		if !ok || len(literal.Elts) == 0 {
			return true
		}

		if kind := foreignLiteral(pkg, literal, oas); kind.belongs != "" {
			position := pkg.Fset.Position(literal.Pos())
			findings = append(findings, fmt.Sprintf(
				"%s:%d: %s is built by literal in a handler; %s",
				position.Filename,
				position.Line,
				kind.name,
				kind.belongs,
			))
		}

		return true
	})

	return findings
}

// applicationCalls reports the second application call of a method: a call
// whose function is a method selected from a field of the method's own
// receiver. Nothing here knows what an application is; a handler's
// collaborators are the fields of its receiver, so a call through one is an
// application call.
func applicationCalls(pkg *packages.Package, function *ast.FuncDecl) []string {
	if function.Recv == nil || len(function.Recv.List) == 0 || len(function.Recv.List[0].Names) == 0 {
		return nil
	}

	receiver := pkg.TypesInfo.Defs[function.Recv.List[0].Names[0]]
	if receiver == nil {
		return nil
	}

	calls := (&pather{pkg: pkg, receiver: receiver}).path(function.Body)

	if len(calls) < secondCall {
		return nil
	}

	position := pkg.Fset.Position(calls[1])

	return []string{fmt.Sprintf(
		"%s:%d: %s makes %d application calls on one path; a handler is decode, one application call, encode",
		position.Filename, position.Line, function.Name.Name, len(calls),
	)}
}

// pather finds the application calls that can run on one path through a body.
// Branches are alternatives, so a call in each arm of an if or a switch is one
// call per path, and a branch that returns cannot be followed by what comes
// after it; only calls a single execution can reach together count.
type pather struct {
	pkg      *packages.Package
	receiver types.Object
}

// flow is what a node contributes to the paths through a body: the heaviest
// path that leaves it by falling through, the heaviest that ends inside it
// (a return, a panic), and whether anything falls through at all.
type flow struct {
	through []token.Pos
	ended   []token.Pos
	falls   bool
}

// heaviest returns the longer of the two ways out of a body.
func (f flow) heaviest() []token.Pos {
	return longer(f.through, f.ended)
}

func longer(left, right []token.Pos) []token.Pos {
	if len(right) > len(left) {
		return right
	}

	return left
}

// then runs next after f: the paths that fall out of f continue into next.
func (f flow) then(next flow) flow {
	if !f.falls {
		return f
	}

	return flow{
		through: slices.Concat(f.through, next.through),
		ended:   longer(f.ended, slices.Concat(f.through, next.ended)),
		falls:   next.falls,
	}
}

// either is the flow of alternatives: one of them runs.
func either(alternatives ...flow) flow {
	out := flow{through: nil, ended: nil, falls: false}

	for _, alternative := range alternatives {
		out.ended = longer(out.ended, alternative.ended)

		if alternative.falls {
			out.falls = true
			out.through = longer(out.through, alternative.through)
		}
	}

	return out
}

var nothing = flow{through: nil, ended: nil, falls: true} //nolint:gochecknoglobals // an immutable zero flow

// path returns the calls on the heaviest path through a function body.
func (p *pather) path(body *ast.BlockStmt) []token.Pos {
	return p.flowOf(body).heaviest()
}

func (p *pather) flowOf(node ast.Node) flow {
	switch typed := node.(type) {
	case nil:
		return nothing
	case *ast.BlockStmt:
		return p.list(stmtNodes(typed.List)...)
	case *ast.LabeledStmt:
		return p.flowOf(typed.Stmt)
	case *ast.FuncLit:
		return flow{through: p.flowOf(typed.Body).heaviest(), ended: nil, falls: true}
	case *ast.ReturnStmt:
		return flow{through: nil, ended: p.exprs(typed.Results), falls: false}
	case *ast.CallExpr:
		return p.call(typed)
	case *ast.IfStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt,
		*ast.CaseClause, *ast.CommClause, *ast.ForStmt, *ast.RangeStmt:
		return p.control(node)
	}

	return p.exprsOf(node)
}

// control is the flow of a statement that branches or loops.
func (p *pather) control(node ast.Node) flow {
	switch typed := node.(type) {
	case *ast.IfStmt:
		other := nothing
		if typed.Else != nil {
			other = p.flowOf(typed.Else)
		}

		return p.list(typed.Init, typed.Cond).then(either(p.flowOf(typed.Body), other))
	case *ast.SwitchStmt:
		return p.list(typed.Init, typed.Tag).then(p.arms(typed.Body))
	case *ast.TypeSwitchStmt:
		return p.list(typed.Init, typed.Assign).then(p.arms(typed.Body))
	case *ast.SelectStmt:
		return p.arms(typed.Body)
	case *ast.CaseClause:
		return p.list(exprNodes(typed.List)...).then(p.list(stmtNodes(typed.Body)...))
	case *ast.CommClause:
		return p.flowOf(typed.Comm).then(p.list(stmtNodes(typed.Body)...))
	case *ast.ForStmt:
		return p.loop(p.list(typed.Init, typed.Cond), p.list(typed.Post, typed.Body))
	case *ast.RangeStmt:
		return p.loop(p.flowOf(typed.X), p.flowOf(typed.Body))
	}

	return nothing
}

// list runs nodes one after another.
func (p *pather) list(nodes ...ast.Node) flow {
	out := nothing

	for _, node := range nodes {
		out = out.then(p.flowOf(node))
	}

	return out
}

// arms is a switch's or select's clauses: one runs, and a switch with no
// default can run none.
func (p *pather) arms(body *ast.BlockStmt) flow {
	alternatives := make([]flow, 1, 1+len(body.List))
	alternatives[0] = nothing

	for _, clause := range body.List {
		alternatives = append(alternatives, p.flowOf(clause))
	}

	return either(alternatives...)
}

// loop is a header followed by a body that may run any number of times; its
// calls count once, and the loop may also be skipped.
func (*pather) loop(header, body flow) flow {
	return header.then(either(nothing, body))
}

// call is an application call after the calls inside its function and arguments.
func (p *pather) call(call *ast.CallExpr) flow {
	inner := p.exprsOf(call)

	if callsReceiverField(p.pkg, call, p.receiver) {
		inner.through = append(slices.Clone(inner.through), call.Pos())
	}

	if ident, ok := call.Fun.(*ast.Ident); ok && ident.Name == "panic" {
		return flow{through: nil, ended: inner.through, falls: false}
	}

	return inner
}

// exprsOf is the flow of a node with no control flow of its own: the calls
// among its direct children, in order.
func (p *pather) exprsOf(node ast.Node) flow {
	out := nothing

	ast.Inspect(node, func(child ast.Node) bool {
		if child == nil || child == node {
			return true
		}

		out = out.then(p.flowOf(child))

		return false
	})

	return out
}

func (p *pather) exprs(list []ast.Expr) []token.Pos {
	return p.list(exprNodes(list)...).heaviest()
}

func stmtNodes(list []ast.Stmt) []ast.Node {
	nodes := make([]ast.Node, len(list))
	for i, stmt := range list {
		nodes[i] = stmt
	}

	return nodes
}

func exprNodes(list []ast.Expr) []ast.Node {
	nodes := make([]ast.Node, len(list))
	for i, expr := range list {
		nodes[i] = expr
	}

	return nodes
}

// callsReceiverField reports whether call is `receiver.field.Method(...)`.
func callsReceiverField(pkg *packages.Package, call *ast.CallExpr, receiver types.Object) bool {
	method, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}

	field, ok := method.X.(*ast.SelectorExpr)
	if !ok {
		return false
	}

	base, ok := field.X.(*ast.Ident)
	if !ok || pkg.TypesInfo.Uses[base] != receiver {
		return false
	}

	selection := pkg.TypesInfo.Selections[field]

	return selection != nil && selection.Kind() == types.FieldVal
}

// foreignKind says where a literal belongs and names its type as it is written
// at a call; the zero value means the literal is fine.
type foreignKind struct{ belongs, name string }

// foreignLiteral reports whether the literal builds a type that has a builder
// of its own: an application type (decode builds it) or a type of the generated
// contract package (encode builds it).
func foreignLiteral(pkg *packages.Package, literal *ast.CompositeLit, oas *types.Package) foreignKind {
	named, ok := types.Unalias(pkg.TypesInfo.TypeOf(literal)).(*types.Named)
	if !ok {
		return foreignKind{belongs: "", name: ""}
	}

	object := named.Origin().Obj()
	home := object.Pkg()

	if home == nil || !object.Exported() {
		return foreignKind{belongs: "", name: ""}
	}

	name := home.Name() + "." + object.Name()

	switch {
	case home.Path() == oas.Path():
		return foreignKind{belongs: "a projection is built in encode", name: name}
	case strings.Contains(home.Path()+"/", appSegment) && strings.HasSuffix(object.Name(), "Resp"):
		return foreignKind{belongs: "results are built by the app", name: name}
	case strings.Contains(home.Path()+"/", appSegment):
		return foreignKind{belongs: "a DTO is built in decode", name: name}
	default:
		return foreignKind{belongs: "", name: ""}
	}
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
