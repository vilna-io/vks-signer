// Command app is the program behind `mise run lint:app`: three conventions of the
// application layer that a reviewer used to carry alone, each a finding with a
// directive that says why when the code is right to break it.
//
// (a) An exported method of an exported type in internal/app does not return an
// entity. A result that names a type from a domain
// package whose package comment says `Kind: entity` — and that is an entity itself, a struct
// with a constructor by the rule of lint:entityliteral or any pointer-receiver method (the package's value types, such as a
// status or a StateChange, may cross) — through a pointer, a slice, a
// map or a type argument — lets the interface layer call the domain's own methods.
// A type whose doc comment says `Kind: worker-facing surface` is exempt, and so is
// every type of a package whose package comment does: such a surface is called by a
// worker of the same process, which owns the aggregate. So is the Refs container of
// the resolver: its accessors hand the
// mapper in the same package the entities it reads, and the response built from
// them is a view. Interface methods are not read: a port speaks domain types by
// design.
//
// (b) A StateChange, or a null.Null[StateChange], is not dropped. A result of that type assigned to the blank identifier, or
// a call statement that discards it, is a finding unless a comment on the statement
// or on the line above says `//lint:receipt <reason>`: the receipt is consumed by
// whoever needs the edge, and a drop is the rarer, visible case. The reason is
// required, and a bare directive is still a finding.
//
// (c) A port method named Get*, Lock* or Lookup* does not answer (*T, error) for a
// T of the domain. A lookup whose miss is normal
// answers (T, bool, error), and a nil pointer is no signal. A lookup whose miss is
// an error by contract says so on the method with
// `//lint:absent-is-error <reason>`. Only interface methods declared in internal/app
// are ports here.
//
// Checks (a) and (c) read internal/app; (b) reads internal/app and internal/workers,
// where the commands are applied. Test files and generated files are not read, and a
// module with no domain directory has nothing to check and passes.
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

	defaultDomain       = "internal/domain"
	defaultApp          = "internal/app"
	defaultReceiptScope = "internal/app,internal/workers"
	defaultNull         = "github.com/gokern/null"

	receiptDirective = "lint:receipt"
	absentDirective  = "lint:absent-is-error"

	entityKind        = "entity"
	refsType          = "Refs"
	workerSurfaceKind = "worker-facing surface"
	stateChangeName   = "StateChange"
	nullName          = "Null"

	generatedPrefix = "// Code generated "
	generatedSuffix = " DO NOT EDIT."
)

// kindLine finds the `Kind: <kind>.` sentence of a package or type comment.
var kindLine = regexp.MustCompile(`Kind:\s*([^.\n]+)`)

// lookupName matches a lookup verb followed by the end of the name or an upper-case
// letter or digit, so GetByPID and LockNextExpired match and Getaway does not.
var lookupName = regexp.MustCompile(`^(Get|Lock|Lookup)([A-Z0-9_]|$)`)

// config is what one run reads.
type config struct {
	domain       string
	app          []string
	receiptScope []string
	null         string
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, nil))
}

// run loads the packages named by the arguments (./... when none) and returns the
// exit code: 0 when every check is clean, 1 when one has a finding, 2 when the
// packages could not be loaded. env, when set, is the environment the loader runs
// under.
func run(args []string, stdout, stderr io.Writer, env []string) int {
	flags := flag.NewFlagSet("app", flag.ContinueOnError)
	flags.SetOutput(stderr)

	domain := flags.String("domain", defaultDomain, "module-relative directory holding the domain packages")
	app := flags.String("app", defaultApp, "comma-separated module-relative directories read by checks (a) and (c)")
	receipts := flags.String(
		"receipts",
		defaultReceiptScope,
		"comma-separated module-relative directories read by check (b)",
	)
	nullPath := flags.String("null", defaultNull, "import path of the nullable-value container")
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

	cfg := config{
		domain:       *domain,
		app:          strings.Split(*app, ","),
		receiptScope: strings.Split(*receipts, ","),
		null:         *nullPath,
	}

	if !hasDomain(pkgs, cfg.domain) {
		_, _ = fmt.Fprintf(stdout, "app OK: the module has no %s — nothing to check\n", cfg.domain)

		return exitOK
	}

	findings := newChecker(pkgs, cfg).findings()

	if len(findings) == 0 {
		_, _ = fmt.Fprintln(
			stdout,
			"app OK: no entity returned, no receipt dropped, no pointer lookup without a reason",
		)

		return exitOK
	}

	slices.Sort(findings)
	_, _ = fmt.Fprintln(
		stderr,
		"application-layer findings:",
	)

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
		_, _ = fmt.Fprintf(stderr, "app: load: %v\n", err)

		return nil, werr.Wrap(errLoad)
	}

	var failed bool

	for _, pkg := range pkgs {
		for _, loadErr := range pkg.Errors {
			_, _ = fmt.Fprintf(stderr, "app: %s: %v\n", pkg.PkgPath, loadErr)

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

func inDirs(pkg *packages.Package, dirs []string) bool {
	path := relative(pkg)

	return slices.ContainsFunc(dirs, func(dir string) bool {
		return path == dir || strings.HasPrefix(path, dir+"/")
	})
}

// checker holds what the three checks share: the config, the kind line of every
// loaded package by import path, and the source files read for the comment test.
type checker struct {
	pkgs   []*packages.Package
	cfg    config
	kinds  map[string]string
	source map[string][]byte
}

func newChecker(pkgs []*packages.Package, cfg config) *checker {
	kinds := make(map[string]string, len(pkgs))

	for _, pkg := range pkgs {
		kind := packageKind(pkg)
		if kind != "" {
			kinds[pkg.PkgPath] = kind
		}
	}

	return &checker{pkgs: pkgs, cfg: cfg, kinds: kinds, source: map[string][]byte{}}
}

// packageKind returns the kind a package's comment declares, or "".
func packageKind(pkg *packages.Package) string {
	for _, file := range pkg.Syntax {
		if kind := kindOf(file.Doc); kind != "" {
			return kind
		}
	}

	return ""
}

// kindOf returns the kind a comment group declares: `Kind: entity.` is "entity".
func kindOf(group *ast.CommentGroup) string {
	if group == nil {
		return ""
	}

	match := kindLine.FindStringSubmatch(group.Text())
	if match == nil {
		return ""
	}

	return strings.TrimSpace(match[1])
}

func (c *checker) findings() []string {
	findings := make([]string, 0, len(c.pkgs))

	for _, pkg := range c.pkgs {
		findings = append(findings, c.checkPackage(pkg)...)
	}

	return findings
}

// checkPackage runs the checks that read this package, over its production files.
func (c *checker) checkPackage(pkg *packages.Package) []string {
	app := inDirs(pkg, c.cfg.app)
	receipts := inDirs(pkg, c.cfg.receiptScope)

	var findings []string

	surfaces := packageSurfaces(pkg)

	if app {
		findings = append(findings, c.promotedEntityReturns(pkg, surfaces)...)
	}

	for index, file := range pkg.Syntax {
		name := pkg.CompiledGoFiles[index]
		if strings.HasSuffix(name, "_test.go") || isGenerated(file) {
			continue
		}

		if app {
			findings = append(findings, c.entityReturns(pkg, file, surfaces)...)
			findings = append(findings, c.pointerLookups(pkg, file, name)...)
		}

		if receipts {
			findings = append(findings, c.droppedReceipts(pkg, file, name)...)
		}
	}

	return findings
}

// ---------------------------------------------------------------------------
// (a) an entity leaves the app
// ---------------------------------------------------------------------------

// entityReturns reports an exported method of an exported type whose result names
// an entity of the domain, unless the type is a worker-facing surface.
func (c *checker) entityReturns(pkg *packages.Package, file *ast.File, surfaces map[string]bool) []string {
	if c.kinds[pkg.PkgPath] == workerSurfaceKind {
		return nil
	}

	var findings []string

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv == nil || !fn.Name.IsExported() {
			continue
		}

		receiver := receiverName(fn)
		if exemptReceiver(receiver, surfaces) {
			continue
		}

		entity := c.entityResult(pkg, fn)
		if entity == "" {
			continue
		}

		position := pkg.Fset.Position(fn.Name.Pos())
		findings = append(findings, fmt.Sprintf(
			"%s:%d: %s.%s returns the entity %s; return a DTO, a view or a primitive, "+
				"or declare the type `// Kind: worker-facing surface`",
			position.Filename, position.Line, receiver, fn.Name.Name, entity))
	}

	return findings
}

// exemptReceiver reports whether a method of this receiver is not read: the type is not
// exported, it is the Refs container of the resolver, or it is a declared worker-facing
// surface.
func exemptReceiver(receiver string, surfaces map[string]bool) bool {
	if surfaces[receiver] {
		return true
	}

	return receiver == refsType || !ast.IsExported(receiver)
}

// entityResult returns the first entity the method's results name, or "".
func (c *checker) entityResult(pkg *packages.Package, fn *ast.FuncDecl) string {
	method, ok := pkg.TypesInfo.Defs[fn.Name].(*types.Func)
	if !ok {
		return ""
	}

	signature, ok := method.Type().(*types.Signature)
	if !ok {
		return ""
	}

	return c.entityInResults(signature, pkg)
}

// entityInResults returns the first entity a signature's results name, or "".
func (c *checker) entityInResults(signature *types.Signature, pkg *packages.Package) string {
	for result := range signature.Results().Variables() {
		if entity := c.entityIn(result.Type(), pkg, map[types.Type]bool{}); entity != "" {
			return entity
		}
	}

	return ""
}

// promotedEntityReturns reports an exported method an exported type gets from an embedded
// field: it is declared elsewhere, so the declaration scan never sees it, and it is as much
// part of the type's surface as a method written on it.
func (c *checker) promotedEntityReturns(pkg *packages.Package, surfaces map[string]bool) []string {
	if c.kinds[pkg.PkgPath] == workerSurfaceKind {
		return nil
	}

	var findings []string

	scope := pkg.Types.Scope()

	for _, name := range scope.Names() {
		object, ok := scope.Lookup(name).(*types.TypeName)
		if !ok || exemptReceiver(name, surfaces) {
			continue
		}

		findings = append(findings, c.promotedOf(pkg, object)...)
	}

	return findings
}

// promotedOf reports the promoted methods of one type that return an entity.
func (c *checker) promotedOf(pkg *packages.Package, object *types.TypeName) []string {
	var findings []string

	for _, method := range promotedMethods(object) {
		signature, isSignature := method.Type().(*types.Signature)
		if !isSignature {
			continue
		}

		if entity := c.entityInResults(signature, pkg); entity != "" {
			position := pkg.Fset.Position(object.Pos())
			findings = append(findings, fmt.Sprintf(
				"%s:%d: %s.%s (promoted) returns the entity %s; return a DTO, a view or a primitive, "+
					"or declare the type `// Kind: worker-facing surface`",
				position.Filename, position.Line, object.Name(), method.Name(), entity))
		}
	}

	return findings
}

// promotedMethods returns the exported methods a struct type gets through embedding.
func promotedMethods(object *types.TypeName) []*types.Func {
	if _, isStruct := object.Type().Underlying().(*types.Struct); !isStruct {
		return nil
	}

	var promoted []*types.Func

	for selection := range types.NewMethodSet(types.NewPointer(object.Type())).Methods() {
		method, isFunc := selection.Obj().(*types.Func)
		if isFunc && method.Exported() && len(selection.Index()) > 1 {
			promoted = append(promoted, method)
		}
	}

	return promoted
}

// packageSurfaces returns the types of the whole package whose doc comment declares them a
// worker-facing surface: a type is declared in one file and its methods are spread over
// others.
func packageSurfaces(pkg *packages.Package) map[string]bool {
	surfaces := map[string]bool{}

	for _, file := range pkg.Syntax {
		for name := range workerSurfaces(file) {
			surfaces[name] = true
		}
	}

	return surfaces
}

// receiverName returns the name of a method's receiver type without its pointer.
func receiverName(fn *ast.FuncDecl) string {
	expr := fn.Recv.List[0].Type

	for {
		switch typed := expr.(type) {
		case *ast.StarExpr:
			expr = typed.X
		case *ast.ParenExpr:
			expr = typed.X
		case *ast.IndexExpr:
			expr = typed.X
		case *ast.IndexListExpr:
			expr = typed.X
		case *ast.Ident:
			return typed.Name
		default:
			return ""
		}
	}
}

// workerSurfaces returns the types of the file whose doc comment declares them a
// worker-facing surface.
func workerSurfaces(file *ast.File) map[string]bool {
	surfaces := map[string]bool{}

	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}

		for _, spec := range gen.Specs {
			typed, isType := spec.(*ast.TypeSpec)
			if isType && kindOf(typeDoc(gen, typed)) == workerSurfaceKind {
				surfaces[typed.Name.Name] = true
			}
		}
	}

	return surfaces
}

// typeDoc returns the comment that documents a type: its own, or the declaration's
// when the declaration holds that one type.
func typeDoc(gen *ast.GenDecl, spec *ast.TypeSpec) *ast.CommentGroup {
	if spec.Doc == nil && len(gen.Specs) == 1 {
		return gen.Doc
	}

	return spec.Doc
}

// entityIn returns the first entity of the domain a type names, written as it is at
// a call (`invoice.Invoice`), looking through pointers, slices, arrays, channels,
// maps and type arguments. A struct's fields and an interface's methods are not
// looked into: a response type that holds views is the point of the rule.
func (c *checker) entityIn(typ types.Type, pkg *packages.Package, seen map[types.Type]bool) string {
	resolved := types.Unalias(typ)
	if seen[resolved] {
		return ""
	}

	seen[resolved] = true

	switch typed := resolved.(type) {
	case *types.Named:
		return c.entityInNamed(typed, pkg, seen)
	case *types.Signature:
		return c.entityInResults(typed, pkg)
	case *types.Map:
		if entity := c.entityIn(typed.Key(), pkg, seen); entity != "" {
			return entity
		}

		return c.entityIn(typed.Elem(), pkg, seen)
	default:
		if elem, ok := elementOf(resolved); ok {
			return c.entityIn(elem, pkg, seen)
		}

		return ""
	}
}

// entityInNamed reports the type itself when it is an entity, and otherwise looks
// through its type arguments.
func (c *checker) entityInNamed(named *types.Named, pkg *packages.Package, seen map[types.Type]bool) string {
	object := named.Origin().Obj()
	if home := object.Pkg(); home != nil && c.underDomain(pkg, home.Path()) && c.kinds[home.Path()] == entityKind &&
		isEntityType(home, object) {
		return home.Name() + "." + object.Name()
	}

	for argument := range named.TypeArgs().Types() {
		if entity := c.entityIn(argument, pkg, seen); entity != "" {
			return entity
		}
	}

	// A defined slice, map, array, pointer or channel type (`type Invoices []invoice.Invoice`)
	// is its elements; a defined struct or interface is a type of its own.
	switch named.Underlying().(type) {
	case *types.Struct, *types.Interface, *types.Basic, *types.Signature:
		return ""
	default:
		return c.entityIn(named.Underlying(), pkg, seen)
	}
}

// isEntityType reports whether a type of an entity package is an entity: a struct that has a
// constructor by the rule lint:entityliteral uses (New<Type> or Parse<Type>, or a bare New or
// Parse whose first result is the type or a pointer to it), or any pointer-receiver method. An
// entity's commands mutate it, while a value object uses value receivers, so
// a pointer receiver says "entity" even when the only constructor wraps the type in another
// (`NewRawKey` returning `RawKey{Key}`). The package also holds value types (a status, an
// identifier, a StateChange), which no layer is kept from handling.
func isEntityType(home *types.Package, object *types.TypeName) bool {
	if _, isStruct := object.Type().Underlying().(*types.Struct); !isStruct {
		return false
	}

	return hasConstructor(home, object) || hasPointerMethod(object)
}

// hasConstructor reports whether the type's package declares a constructor for it.
func hasConstructor(home *types.Package, object *types.TypeName) bool {
	for _, prefix := range []string{"New", "Parse"} {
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

// hasPointerMethod reports whether any method of the type has a pointer receiver.
func hasPointerMethod(object *types.TypeName) bool {
	named, ok := object.Type().(*types.Named)
	if !ok {
		return false
	}

	for method := range named.Methods() {
		signature, isSignature := method.Type().(*types.Signature)
		if !isSignature {
			continue
		}

		if _, isPointer := signature.Recv().Type().(*types.Pointer); isPointer {
			return true
		}
	}

	return false
}

// firstResultIs reports whether the function's first result is the type or a pointer to it.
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

// elementOf returns the element type of a pointer, slice, array or channel.
func elementOf(typ types.Type) (types.Type, bool) {
	switch typed := typ.(type) {
	case *types.Pointer:
		return typed.Elem(), true
	case *types.Slice:
		return typed.Elem(), true
	case *types.Array:
		return typed.Elem(), true
	case *types.Chan:
		return typed.Elem(), true
	default:
		return nil, false
	}
}

// underDomain reports whether path is a package of the module's domain directory.
func (c *checker) underDomain(pkg *packages.Package, path string) bool {
	if pkg.Module == nil {
		return false
	}

	return strings.HasPrefix(path, pkg.Module.Path+"/"+c.cfg.domain+"/")
}

// ---------------------------------------------------------------------------
// (b) a receipt is dropped
// ---------------------------------------------------------------------------

// droppedReceipts reports a StateChange discarded without a reason: assigned to the
// blank identifier, or returned by a call used as a statement.
func (c *checker) droppedReceipts(pkg *packages.Package, file *ast.File, filename string) []string {
	var findings []string

	ast.Inspect(file, func(node ast.Node) bool {
		how := c.drop(pkg, node)
		if how == "" || c.annotated(pkg, file, filename, node, receiptDirective) {
			return true
		}

		position := pkg.Fset.Position(node.Pos())
		findings = append(findings, fmt.Sprintf(
			"%s:%d: a StateChange is %s; hand it to whoever needs the edge, "+
				"or say why nothing does with `//lint:receipt <reason>`",
			position.Filename, position.Line, how))

		return true
	})

	return findings
}

// drop says how a statement discards a receipt, or "" when it does not.
func (c *checker) drop(pkg *packages.Package, node ast.Node) string {
	switch typed := node.(type) {
	case *ast.AssignStmt:
		if c.blankReceipt(pkg, typed.Lhs, typed.Rhs) {
			return "assigned to _"
		}
	case *ast.ValueSpec:
		if c.blankValueSpec(pkg, typed) {
			return "assigned to _"
		}
	default:
		if call, how := calledStatement(node); call != nil && c.discards(pkg, call) {
			return how
		}
	}

	return ""
}

// blankValueSpec reports a receipt assigned to _ in a var declaration.
func (c *checker) blankValueSpec(pkg *packages.Package, spec *ast.ValueSpec) bool {
	names := make([]ast.Expr, len(spec.Names))
	for i, name := range spec.Names {
		names[i] = name
	}

	return c.blankReceipt(pkg, names, spec.Values)
}

// calledStatement returns the call a statement runs and the wording for discarding its
// results: a call statement, a defer and a go statement all drop what the call returns.
func calledStatement(node ast.Node) (ast.Expr, string) {
	switch typed := node.(type) {
	case *ast.ExprStmt:
		return typed.X, "discarded by a call statement"
	case *ast.DeferStmt:
		return typed.Call, "discarded by a deferred call"
	case *ast.GoStmt:
		return typed.Call, "discarded by a go statement"
	default:
		return nil, ""
	}
}

// discards reports whether the expression is a call that returns a receipt.
func (c *checker) discards(pkg *packages.Package, expr ast.Expr) bool {
	call, isCall := expr.(*ast.CallExpr)

	return isCall && slices.ContainsFunc(resultTypes(pkg, call), c.isReceipt)
}

// blankReceipt reports whether a receipt lands on a blank identifier in the
// assignment of rhs to lhs.
func (c *checker) blankReceipt(pkg *packages.Package, lhs, rhs []ast.Expr) bool {
	for index, target := range lhs {
		identifier, ok := target.(*ast.Ident)
		if !ok || identifier.Name != "_" {
			continue
		}

		assigned := assignedType(pkg, lhs, rhs, index)
		if assigned != nil && c.isReceipt(assigned) {
			return true
		}
	}

	return false
}

// assignedType is the type that lands on lhs[index]: the matching right-hand side, or
// the matching result of the one call a multi-value assignment unpacks.
func assignedType(pkg *packages.Package, lhs, rhs []ast.Expr, index int) types.Type {
	if len(rhs) == len(lhs) {
		return pkg.TypesInfo.TypeOf(rhs[index])
	}

	if len(rhs) != 1 {
		return nil
	}

	call, isCall := rhs[0].(*ast.CallExpr)
	if !isCall {
		return nil
	}

	results := resultTypes(pkg, call)
	if index >= len(results) {
		return nil
	}

	return results[index]
}

// resultTypes returns the types a call produces, one per result.
func resultTypes(pkg *packages.Package, call *ast.CallExpr) []types.Type {
	typ := pkg.TypesInfo.TypeOf(call)

	tuple, ok := typ.(*types.Tuple)
	if !ok {
		if typ == nil {
			return nil
		}

		return []types.Type{typ}
	}

	out := make([]types.Type, 0, tuple.Len())
	for variable := range tuple.Variables() {
		out = append(out, variable.Type())
	}

	return out
}

// isReceipt reports whether the type is a domain StateChange or a null.Null of one.
func (c *checker) isReceipt(typ types.Type) bool {
	named, ok := types.Unalias(typ).(*types.Named)
	if !ok {
		return false
	}

	object := named.Origin().Obj()
	home := object.Pkg()

	if home == nil {
		return false
	}

	if object.Name() == stateChangeName && strings.Contains(home.Path(), "/"+c.cfg.domain+"/") {
		return true
	}

	return object.Name() == nullName && home.Path() == c.cfg.null &&
		named.TypeArgs().Len() == 1 && c.isReceipt(named.TypeArgs().At(0))
}

// ---------------------------------------------------------------------------
// (c) a pointer lookup in a port
// ---------------------------------------------------------------------------

// pointerLookups reports a port method named Get*, Lock* or Lookup* that answers
// (*T, error) for a T of the domain without saying the miss is an error.
func (c *checker) pointerLookups(pkg *packages.Package, file *ast.File, filename string) []string {
	var findings []string

	ast.Inspect(file, func(node ast.Node) bool {
		if iface, ok := node.(*ast.InterfaceType); ok {
			findings = append(findings, c.interfaceLookups(pkg, file, filename, iface)...)
		}

		return true
	})

	return findings
}

// interfaceLookups reports the lookups of one interface type.
func (c *checker) interfaceLookups(
	pkg *packages.Package,
	file *ast.File,
	filename string,
	iface *ast.InterfaceType,
) []string {
	var findings []string

	for _, method := range iface.Methods.List {
		if len(method.Names) != 1 || !lookupName.MatchString(method.Names[0].Name) {
			continue
		}

		target, matches := c.pointerLookup(pkg, method.Names[0])
		if !matches || c.annotated(pkg, file, filename, method, absentDirective) {
			continue
		}

		position := pkg.Fset.Position(method.Names[0].Pos())
		findings = append(findings, fmt.Sprintf(
			"%s:%d: port method %s answers (*%s, error); a lookup whose miss is normal answers (T, bool, error) "+
				"and one whose miss is an error says so with `//lint:absent-is-error <reason>`",
			position.Filename, position.Line, method.Names[0].Name, target))
	}

	return findings
}

// pointerLookup reports whether the method answers exactly (*T, error) for a T of
// the domain, and names T.
func (c *checker) pointerLookup(pkg *packages.Package, name *ast.Ident) (string, bool) {
	method, ok := pkg.TypesInfo.Defs[name].(*types.Func)
	if !ok {
		return "", false
	}

	signature, ok := method.Type().(*types.Signature)
	if !ok || signature.Results().Len() != 2 || !isError(signature.Results().At(1).Type()) {
		return "", false
	}

	pointer, ok := types.Unalias(signature.Results().At(0).Type()).(*types.Pointer)
	if !ok {
		return "", false
	}

	named, ok := types.Unalias(pointer.Elem()).(*types.Named)
	if !ok {
		return "", false
	}

	object := named.Origin().Obj()
	if home := object.Pkg(); home == nil || !c.underDomain(pkg, home.Path()) {
		return "", false
	}

	return object.Pkg().Name() + "." + object.Name(), true
}

func isError(typ types.Type) bool {
	return types.Identical(typ, types.Universe.Lookup("error").Type())
}

// ---------------------------------------------------------------------------
// directives
// ---------------------------------------------------------------------------

// annotated reports whether a comment on the node's lines, or one on its own line
// directly above, carries the directive with a reason. A trailing comment of the
// previous line belongs to that line and is not read.
func (c *checker) annotated(
	pkg *packages.Package,
	file *ast.File,
	filename string,
	node ast.Node,
	directive string,
) bool {
	first := pkg.Fset.Position(node.Pos()).Line
	last := pkg.Fset.Position(node.End()).Line

	for _, group := range file.Comments {
		start := pkg.Fset.Position(group.Pos())
		end := pkg.Fset.Position(group.End())

		inside := start.Line >= first && end.Line <= last
		above := end.Line == first-1 && c.ownLine(filename, start)

		if (inside || above) && groupHasDirective(group, directive) {
			return true
		}
	}

	return false
}

func groupHasDirective(group *ast.CommentGroup, directive string) bool {
	return slices.ContainsFunc(group.List, func(comment *ast.Comment) bool {
		return hasDirective(comment.Text, directive)
	})
}

// hasDirective reports whether the comment is `//<directive> <reason>` with a
// reason.
func hasDirective(text, directive string) bool {
	body := strings.TrimSpace(strings.TrimPrefix(text, "//"))

	reason, found := strings.CutPrefix(body, directive)

	return found && strings.TrimSpace(reason) != ""
}

// ownLine reports whether nothing but white space precedes the comment on its line.
func (c *checker) ownLine(filename string, position token.Position) bool {
	src, loaded := c.source[filename]
	if !loaded {
		data, err := os.ReadFile(filename) //nolint:gosec // a file the loader just parsed
		if err == nil {
			src = data
		}

		c.source[filename] = src
	}

	lineStart := position.Offset - (position.Column - 1)
	if src == nil || lineStart < 0 || position.Offset > len(src) {
		return true
	}

	return strings.TrimSpace(string(src[lineStart:position.Offset])) == ""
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
