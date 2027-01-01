// Command view is the program behind `mise run lint:view`: the presentation values of
// internal/view are named, closed and sealed alike in every service, and nothing
// serializes one directly.
//
// A module without internal/view passes. The view packages are internal/view and every
// package below it (a `v<N>` subtree that serves one version of the API). Tests and
// generated files are never read.
//
// Check A, names and shapes. Every exported type declared in a view package ends in `View`,
// `References` or `Input`; a sealed interface ends in `View` like the rest. No type is a
// named basic type (`type Status string`: the value is a string, or a domain type the view
// does not own). Every exported interface is sealed by an unexported method (embedding a sealed
// interface counts) and carries `//sumtype:decl` in the doc of its own, ungrouped declaration, so `gochecksumtype` checks every switch over it in any
// package. Every exported function that returns a `…View` is named `To…View` (or `…Views`),
// `Parse…` or `Validate…`; a `To*` function returns no `error`: the mapper stays infallible, and a gate
// that can fail is named `Parse*` or `Validate*`. An `…Input` type is a constructor's
// parameter and nothing else: it is never a struct field, a slice or map element or a
// result of a function, in the view packages or anywhere else under internal/.
//
// Check B, field-type closure. An exported field of an exported view type, and the key,
// element or type argument inside it, names no type declared in <module>/internal/** outside
// the view packages (a domain entity, value object or typed id), no `any` or other
// interface literal, no func and no chan. Predeclared, standard-library and vendor types
// (`uuid.UUID`, `null.Null[T]` over an allowed T, `bigint.Int`), other view types and
// sealed view interfaces pass. An `…Input` type is not read: it carries domain values on
// purpose.
//
// Check C, no direct serialization of a view. In a non-test, non-generated file under
// internal/ outside the view packages, a call of encoding/json `Marshal`, `MarshalIndent`,
// `Unmarshal`, `(*Encoder).Encode` or `(*Decoder).Decode` (and the `Marshal*`/`Unmarshal*`
// of encoding/json/v2) is a finding when its value argument's static type reaches a view
// type through the fields encoding/json visits: exported, not tagged `json:"-"`, embedded
// structs included. The walk stops at a type that implements json.Marshaler or
// json.Unmarshaler (and encoding.TextMarshaler or TextUnmarshaler, which encoding/json
// also honours), and an interface-typed argument is not followed. A generic function that
// serializes a value of its type parameter is followed to its instantiations (generic.go): the
// instantiation with a type that reaches a view is the finding. A
// stored record is written by a snapshot codec that owns its field set,
// never by marshalling a view or a result that holds one. A call that must stay says
// why on its own line or the line above: `//lint:view <reason>`; a marker without a
// reason is a finding too.
//
// Imports of the view packages are depguard's (`view-purity`) and arch-lint's; this
// program reads types.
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
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/gokern/werr/v2"
	"golang.org/x/tools/go/packages"
)

const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2

	viewDir      = "internal/view"
	internalDir  = "internal"
	generatedPre = "// Code generated "
	generatedSuf = " DO NOT EDIT."

	sumtypeDirective = "//sumtype:decl"
	escapeDirective  = "lint:view"
)

// allowedSuffixes are the endings an exported type of a view package may have.
func allowedSuffixes() []string { return []string{"View", "References", "Input"} }

var errLoad = errors.New("packages did not load")

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, nil))
}

// run loads the packages named by the arguments (./... when none) and returns the exit code:
// 0 when every check passes, 1 when a finding exists, 2 when the packages did not load. env,
// when set, is the environment the loader runs under.
func run(args []string, stdout, stderr io.Writer, env []string) int {
	flags := flag.NewFlagSet("view", flag.ContinueOnError)
	flags.SetOutput(stderr)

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

	module := modulePath(pkgs)
	views := viewPackages(pkgs, module)

	if len(views) == 0 {
		_, _ = fmt.Fprintln(stdout, "view OK: the module has no internal/view — nothing to check")

		return exitOK
	}

	findings := checkAll(pkgs, module)
	if len(findings) == 0 {
		_, _ = fmt.Fprintln(stdout, "view OK: names, field types and serialization of the view packages")

		return exitOK
	}

	slices.Sort(findings)
	_, _ = fmt.Fprintln(stderr, "view layer:")

	for _, finding := range findings {
		_, _ = fmt.Fprintln(stderr, "  "+finding)
	}

	return exitFindings
}

// load type-checks the module's packages, printing every load error.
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
		_, _ = fmt.Fprintf(stderr, "view: load: %v\n", err)

		return nil, werr.Wrap(errLoad)
	}

	var failed bool

	for _, pkg := range pkgs {
		for _, loadErr := range pkg.Errors {
			_, _ = fmt.Fprintf(stderr, "view: %s: %v\n", pkg.PkgPath, loadErr)

			failed = true
		}
	}

	if failed {
		return nil, werr.Wrap(errLoad)
	}

	return pkgs, nil
}

// modulePath is the path of the module the packages belong to.
func modulePath(pkgs []*packages.Package) string {
	for _, pkg := range pkgs {
		if pkg.Module != nil {
			return pkg.Module.Path
		}
	}

	return ""
}

// isView reports whether path is the module's view package or one below it.
func isView(path, module string) bool {
	root := module + "/" + viewDir

	return path == root || strings.HasPrefix(path, root+"/")
}

// isInternal reports whether path lies under the module's internal directory.
func isInternal(path, module string) bool {
	root := module + "/" + internalDir

	return path == root || strings.HasPrefix(path, root+"/")
}

func viewPackages(pkgs []*packages.Package, module string) []*packages.Package {
	var out []*packages.Package

	for _, pkg := range pkgs {
		if isView(pkg.PkgPath, module) {
			out = append(out, pkg)
		}
	}

	return out
}

// checkAll returns every finding of the three checks.
func checkAll(pkgs []*packages.Package, module string) []string {
	var findings []string

	for _, pkg := range pkgs {
		if isView(pkg.PkgPath, module) {
			findings = append(findings, checkViewPackage(pkg, module)...)
			findings = append(findings, checkInputUse(pkg, module)...)

			continue
		}

		if isInternal(pkg.PkgPath, module) {
			findings = append(findings, checkInputUse(pkg, module)...)
			findings = append(findings, checkSerialization(pkg, module)...)
		}
	}

	scans := scanFiles(pkgs, module)
	findings = append(findings, instantiationFindings(scans, module, collectSerialized(scans))...)

	return findings
}

// production returns the package's non-test, non-generated files with their names.
func production(pkg *packages.Package) map[*ast.File]string {
	files := map[*ast.File]string{}

	for index, file := range pkg.Syntax {
		if index >= len(pkg.CompiledGoFiles) {
			break
		}

		name := pkg.CompiledGoFiles[index]
		if strings.HasSuffix(name, "_test.go") || isGenerated(file) {
			continue
		}

		files[file] = name
	}

	return files
}

func isGenerated(file *ast.File) bool {
	for _, group := range file.Comments {
		if group.Pos() > file.Package {
			break
		}

		for _, comment := range group.List {
			if strings.HasPrefix(comment.Text, generatedPre) && strings.HasSuffix(comment.Text, generatedSuf) {
				return true
			}
		}
	}

	return false
}

func at(pkg *packages.Package, pos token.Pos) string {
	position := pkg.Fset.Position(pos)

	return position.Filename + ":" + strconv.Itoa(position.Line)
}

// ---- checks A and B ----

// checkViewPackage runs checks A and B over the package-level declarations of one view package.
func checkViewPackage(pkg *packages.Package, module string) []string {
	var findings []string

	for file := range production(pkg) {
		for _, decl := range file.Decls {
			findings = append(findings, checkDecl(pkg, module, decl)...)
		}
	}

	return findings
}

func checkDecl(pkg *packages.Package, module string, decl ast.Decl) []string {
	switch concrete := decl.(type) {
	case *ast.GenDecl:
		return checkTypeDecl(pkg, module, concrete)
	case *ast.FuncDecl:
		return checkConstructor(pkg, concrete)
	default:
		return nil
	}
}

func checkTypeDecl(pkg *packages.Package, module string, decl *ast.GenDecl) []string {
	if decl.Tok != token.TYPE {
		return nil
	}

	var findings []string

	for _, spec := range decl.Specs {
		typeSpec, ok := spec.(*ast.TypeSpec)
		if !ok {
			continue
		}

		object, isType := pkg.TypesInfo.Defs[typeSpec.Name].(*types.TypeName)
		if !isType {
			continue
		}

		findings = append(findings, checkNames(pkg, decl, typeSpec, object)...)

		if object.Exported() && !isInterfaceType(object) && !strings.HasSuffix(object.Name(), "Input") {
			findings = append(findings, checkFieldTypes(pkg, module, object)...)
		}
	}

	return findings
}

func isInterfaceType(object *types.TypeName) bool {
	_, ok := object.Type().Underlying().(*types.Interface)

	return ok
}

// checkNames is check A for one declared type: its suffix, its basic underlying type and,
// for an interface, its seal and annotation.
func checkNames(pkg *packages.Package, decl *ast.GenDecl, spec *ast.TypeSpec, object *types.TypeName) []string {
	var findings []string

	name := object.Name()
	where := at(pkg, spec.Pos())

	if basic, isBasic := object.Type().Underlying().(*types.Basic); isBasic {
		findings = append(findings, where+": "+name+" is a named "+basic.Name()+
			": a view value is the plain type, or a domain type the view does not own (check A)")
	}

	if !object.Exported() {
		return findings
	}

	if !hasSuffix(name, allowedSuffixes()) {
		findings = append(
			findings,
			where+": "+name+": an exported view type ends in View, References or Input (check A)",
		)
	}

	iface, isInterface := object.Type().Underlying().(*types.Interface)
	if isInterface {
		findings = append(findings, checkInterface(where, name, decl, iface)...)
	}

	return findings
}

func hasSuffix(name string, suffixes []string) bool {
	return slices.ContainsFunc(suffixes, func(suffix string) bool {
		return len(name) > len(suffix) && strings.HasSuffix(name, suffix)
	})
}

// checkInterface requires an exported interface to be sealed and annotated.
func checkInterface(where, name string, decl *ast.GenDecl, iface *types.Interface) []string {
	var findings []string

	sealed := false

	for method := range iface.Methods() {
		if !method.Exported() {
			sealed = true
		}
	}

	if !sealed {
		findings = append(findings, where+": "+name+
			" is an exported interface without an unexported method, so any package can implement it (check A)")
	}

	if decl.Lparen.IsValid() {
		findings = append(findings, where+": "+name+" is declared in a `type (...)` group, where gochecksumtype"+
			" registers only the last spec: declare a sealed interface on its own (check A)")
	} else if !hasDirective(decl.Doc) {
		findings = append(findings, where+": "+name+" is a sealed interface without `"+sumtypeDirective+
			"` in the doc of its own declaration, so gochecksumtype does not see it (check A)")
	}

	return findings
}

func hasDirective(groups ...*ast.CommentGroup) bool {
	for _, group := range groups {
		if group == nil {
			continue
		}

		for _, comment := range group.List {
			if strings.TrimSpace(comment.Text) == sumtypeDirective {
				return true
			}
		}
	}

	return false
}

// checkConstructor is check A for one top-level function of a view package: a function
// that returns a view is named To…View (infallible), Parse… or Validate… (a retained-fact
// gate that may fail), and a To… function never returns an error.
func checkConstructor(pkg *packages.Package, fn *ast.FuncDecl) []string {
	if fn.Recv != nil || !fn.Name.IsExported() {
		return nil
	}

	object, ok := pkg.TypesInfo.Defs[fn.Name].(*types.Func)
	if !ok {
		return nil
	}

	signature, ok := object.Type().(*types.Signature)
	if !ok {
		return nil
	}

	name := fn.Name.Name
	where := at(pkg, fn.Pos()) + ": " + name

	var findings []string

	if isConstructorName(name) && returnsError(signature) {
		findings = append(findings, where+" returns an error: a To* constructor is"+
			" infallible, a gate that can fail is named Parse* or Validate* (check A)")
	}

	if returnsView(signature) && !isViewFuncName(name) {
		findings = append(findings, where+" returns a view and is not named To…View, Parse… or Validate…"+
			" (check A)")
	}

	return findings
}

func returnsError(signature *types.Signature) bool {
	errorType := types.Universe.Lookup("error").Type()

	for result := range signature.Results().Variables() {
		if types.Identical(result.Type(), errorType) {
			return true
		}
	}

	return false
}

// returnsView reports whether a result is a …View type of a view package, or a pointer,
// slice, array or map of one.
func returnsView(signature *types.Signature) bool {
	for result := range signature.Results().Variables() {
		if isViewResult(result.Type()) {
			return true
		}
	}

	return false
}

func isViewResult(typ types.Type) bool {
	switch concrete := types.Unalias(typ).(type) {
	case *types.Named:
		object := concrete.Obj()

		return object.Pkg() != nil && strings.Contains(object.Pkg().Path(), "/"+viewDir) &&
			strings.HasSuffix(object.Name(), "View")
	case *types.Map:
		return isViewResult(concrete.Elem())
	default:
		if elem, ok := elementOf(concrete); ok {
			return isViewResult(elem)
		}

		return false
	}
}

// isViewFuncName reports whether name is a sanctioned name for a function returning a view.
func isViewFuncName(name string) bool {
	if strings.HasPrefix(name, "Parse") || strings.HasPrefix(name, "Validate") {
		return true
	}

	return isConstructorName(name) && (strings.HasSuffix(name, "View") || strings.HasSuffix(name, "Views"))
}

// isConstructorName reports whether name is To followed by a capital letter.
func isConstructorName(name string) bool {
	rest, ok := strings.CutPrefix(name, "To")

	return ok && rest != "" && rest[0] >= 'A' && rest[0] <= 'Z'
}

// checkFieldTypes is check B for one exported view type: every exported field of a struct,
// or the type itself when it is not a struct.
func checkFieldTypes(pkg *packages.Package, module string, object *types.TypeName) []string {
	var findings []string

	body, isStruct := object.Type().Underlying().(*types.Struct)
	if !isStruct {
		for _, problem := range closure(object.Type().Underlying(), module, map[types.Type]bool{}) {
			findings = append(findings, at(pkg, object.Pos())+": "+object.Name()+": "+problem+" (check B)")
		}

		return findings
	}

	for field := range body.Fields() {
		if !field.Exported() {
			continue
		}

		shown := types.TypeString(field.Type(), types.RelativeTo(pkg.Types))

		for _, problem := range closure(field.Type(), module, map[types.Type]bool{}) {
			findings = append(findings, at(pkg, field.Pos())+": "+object.Name()+"."+field.Name()+" ("+shown+"): "+
				problem+" (check B)")
		}
	}

	return findings
}

// closure returns what is wrong with a type reachable from an exported view field: a type
// the module owns outside the view, an interface literal, a func or a chan. Only exported
// struct fields are read.
func closure(typ types.Type, module string, seen map[types.Type]bool) []string {
	if seen[typ] {
		return nil
	}

	seen[typ] = true

	switch concrete := typ.(type) {
	case *types.Alias:
		return closure(types.Unalias(concrete), module, seen)
	case *types.Named:
		return closureNamed(concrete, module, seen)
	case *types.Map:
		return append(closure(concrete.Key(), module, seen), closure(concrete.Elem(), module, seen)...)
	case *types.Struct:
		return closureStruct(concrete, module, seen)
	case *types.Interface:
		return []string{"an interface literal loses the type; use a sealed view interface or a concrete type"}
	case *types.Signature, *types.Chan:
		return []string{"a func or a chan is not presentation data"}
	default:
		if elem, ok := elementOf(typ); ok {
			return closure(elem, module, seen)
		}

		return nil
	}
}

// elementOf is the element type of a pointer, slice or array.
func elementOf(typ types.Type) (types.Type, bool) {
	switch concrete := typ.(type) {
	case *types.Pointer:
		return concrete.Elem(), true
	case *types.Slice:
		return concrete.Elem(), true
	case *types.Array:
		return concrete.Elem(), true
	default:
		return nil, false
	}
}

func closureStruct(body *types.Struct, module string, seen map[types.Type]bool) []string {
	var out []string

	for field := range body.Fields() {
		if field.Exported() {
			out = append(out, closure(field.Type(), module, seen)...)
		}
	}

	return out
}

func closureNamed(named *types.Named, module string, seen map[types.Type]bool) []string {
	object := named.Obj()

	var out []string

	if object.Pkg() != nil && isInternal(object.Pkg().Path(), module) && !isView(object.Pkg().Path(), module) {
		out = append(out, object.Pkg().Name()+"."+object.Name()+" is declared in the module outside the view "+
			"(a domain value, a typed id or an app type); take its public form")
	}

	for argument := range named.TypeArgs().Types() {
		out = append(out, closure(argument, module, seen)...)
	}

	return out
}

// ---- check A: …Input placement ----

// checkInputUse reports an …Input type of a view package used as a struct field, an element
// or a result, in the package's production files. A struct that is itself the body of an
// …Input type may nest another input.
func checkInputUse(pkg *packages.Package, module string) []string {
	var findings []string

	for file := range production(pkg) {
		inputBodies := inputStructs(file)

		ast.Inspect(file, func(node ast.Node) bool {
			findings = append(findings, inputInNode(pkg, module, inputBodies, node)...)

			return true
		})
	}

	return findings
}

// inputStructs collects the struct bodies of the file's …Input types.
func inputStructs(file *ast.File) map[*ast.StructType]bool {
	bodies := map[*ast.StructType]bool{}

	ast.Inspect(file, func(node ast.Node) bool {
		spec, ok := node.(*ast.TypeSpec)
		if !ok || !strings.HasSuffix(spec.Name.Name, "Input") {
			return true
		}

		if body, isStruct := spec.Type.(*ast.StructType); isStruct {
			bodies[body] = true
		}

		return true
	})

	return bodies
}

func inputInNode(pkg *packages.Package, module string, inputBodies map[*ast.StructType]bool, node ast.Node) []string {
	switch concrete := node.(type) {
	case *ast.StructType:
		if inputBodies[concrete] {
			return nil
		}

		return inputInFields(pkg, module, concrete.Fields, fieldMessage)
	case *ast.FuncType:
		return inputInFields(pkg, module, concrete.Results, resultMessage)
	default:
		return nil
	}
}

const (
	fieldMessage  = "a field holds %s: an Input is a constructor's parameter, never stored or embedded"
	resultMessage = "a result holds %s: an Input is a constructor's parameter, never returned"
)

func inputInFields(pkg *packages.Package, module string, list *ast.FieldList, message string) []string {
	if list == nil {
		return nil
	}

	var findings []string

	for _, field := range list.List {
		input := reachesInput(pkg.TypesInfo.TypeOf(field.Type), module)
		if input != "" {
			findings = append(
				findings,
				at(pkg, field.Pos())+": "+strings.Replace(message, "%s", input, 1)+" (check A, RS6)",
			)
		}
	}

	return findings
}

// reachesInput names the view …Input type that typ is or wraps (pointer, slice, array, map),
// or "".
func reachesInput(typ types.Type, module string) string {
	if typ == nil {
		return ""
	}

	switch concrete := types.Unalias(typ).(type) {
	case *types.Named:
		return namedInput(concrete, module)
	case *types.Map:
		return cmpOr(reachesInput(concrete.Key(), module), reachesInput(concrete.Elem(), module))
	default:
		if elem, ok := elementOf(concrete); ok {
			return reachesInput(elem, module)
		}

		return ""
	}
}

func namedInput(named *types.Named, module string) string {
	object := named.Obj()
	if object.Pkg() != nil && isView(object.Pkg().Path(), module) && strings.HasSuffix(object.Name(), "Input") {
		return object.Pkg().Name() + "." + object.Name()
	}

	for argument := range named.TypeArgs().Types() {
		found := reachesInput(argument, module)
		if found != "" {
			return found
		}
	}

	return ""
}

// ---- check C ----

// serializers maps an encoding/json function or method to the index of its value argument.
func serializers() map[string]int {
	return map[string]int{
		"encoding/json.Marshal":            0,
		"encoding/json.MarshalIndent":      0,
		"encoding/json.Unmarshal":          1,
		"(*encoding/json.Encoder).Encode":  0,
		"(*encoding/json.Decoder).Decode":  0,
		"encoding/json/v2.Marshal":         0,
		"encoding/json/v2.MarshalWrite":    1,
		"encoding/json/v2.MarshalEncode":   1,
		"encoding/json/v2.Unmarshal":       1,
		"encoding/json/v2.UnmarshalRead":   1,
		"encoding/json/v2.UnmarshalDecode": 1,
	}
}

// checkSerialization reports a json call whose value argument reaches a view type.
func checkSerialization(pkg *packages.Package, module string) []string {
	table := serializers()

	var findings []string

	for file, name := range production(pkg) {
		escapes := escapeLines(pkg, file)

		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if ok {
				findings = append(findings, serializationFinding(pkg, module, table, escapes, name, call)...)
			}

			return true
		})
	}

	return findings
}

// serializationFinding is check C for one call.
func serializationFinding(
	pkg *packages.Package, module string, table map[string]int, escapes map[int]string, name string, call *ast.CallExpr,
) []string {
	callee := calleeName(pkg, call)

	index, known := table[callee]
	if !known || index >= len(call.Args) {
		return nil
	}

	reached := reachesView(pkg.TypesInfo.TypeOf(call.Args[index]), module, map[types.Type]bool{})
	if reached == "" {
		return nil
	}

	line := pkg.Fset.Position(call.Pos()).Line
	where := name + ":" + strconv.Itoa(line)

	reason, marked := escapes[line]
	if !marked {
		return []string{where + ": " + callee + " reaches " + reached + ": a stored or sent value is a snapshot or a" +
			" wire type that owns its fields, never a view (check C); `//lint:view <reason>` if it must stay"}
	}

	if reason == "" {
		return []string{where + ": `//" + escapeDirective + "` without a reason"}
	}

	return nil
}

// calleeName is the qualified name of the function or method a call resolves to, or "".
func calleeName(pkg *packages.Package, call *ast.CallExpr) string {
	var ident *ast.Ident

	switch fun := call.Fun.(type) {
	case *ast.SelectorExpr:
		ident = fun.Sel
	case *ast.Ident:
		ident = fun
	default:
		return ""
	}

	fn, ok := pkg.TypesInfo.Uses[ident].(*types.Func)
	if !ok || fn.Pkg() == nil {
		return ""
	}

	return fn.FullName()
}

// escapeLines maps the line a `//lint:view <reason>` comment covers (its own and the next)
// to the reason, empty when none was given.
func escapeLines(pkg *packages.Package, file *ast.File) map[int]string {
	out := map[int]string{}

	for _, group := range file.Comments {
		for _, comment := range group.List {
			text, ok := strings.CutPrefix(comment.Text, "//"+escapeDirective)
			if !ok || text != "" && text[0] != ' ' {
				continue
			}

			reason := strings.TrimSpace(text)
			line := pkg.Fset.Position(comment.Pos()).Line
			out[line] = reason
			out[line+1] = reason
		}
	}

	return out
}

func marshalerNames() []string {
	return []string{"MarshalJSON", "UnmarshalJSON", "MarshalText", "UnmarshalText"}
}

// reachesView names the first view type that encoding/json visits from typ, or "".
func reachesView(typ types.Type, module string, seen map[types.Type]bool) string {
	if typ == nil || seen[typ] {
		return ""
	}

	seen[typ] = true

	switch concrete := typ.(type) {
	case *types.Alias:
		return reachesView(types.Unalias(concrete), module, seen)
	case *types.Named:
		return namedView(concrete, module, seen)
	case *types.Map:
		return cmpOr(reachesView(concrete.Key(), module, seen), reachesView(concrete.Elem(), module, seen))
	case *types.Struct:
		return structView(concrete, module, seen)
	default:
		if elem, ok := elementOf(typ); ok {
			return reachesView(elem, module, seen)
		}

		return ""
	}
}

func namedView(named *types.Named, module string, seen map[types.Type]bool) string {
	object := named.Obj()
	if object.Pkg() != nil && isView(object.Pkg().Path(), module) {
		return object.Pkg().Name() + "." + object.Name()
	}

	if customMarshal(named) {
		return ""
	}

	return reachesView(named.Underlying(), module, seen)
}

func structView(body *types.Struct, module string, seen map[types.Type]bool) string {
	for index := range body.NumFields() {
		field := body.Field(index)
		if !visited(field, body.Tag(index)) {
			continue
		}

		found := reachesView(field.Type(), module, seen)
		if found != "" {
			return found
		}
	}

	return ""
}

// cmpOr is the first non-empty string, or "".
func cmpOr(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}

	return ""
}

// visited reports whether encoding/json visits a struct field: exported (or an embedded
// struct, whose exported fields are promoted) and not tagged `json:"-"`.
func visited(field *types.Var, tag string) bool {
	value, tagged := reflect.StructTag(tag).Lookup("json")
	if tagged && value == "-" {
		return false
	}

	if field.Exported() {
		return true
	}

	if !field.Embedded() {
		return false
	}

	_, isStruct := types.Unalias(derefType(field.Type())).Underlying().(*types.Struct)

	return isStruct
}

func derefType(typ types.Type) types.Type {
	pointer, ok := types.Unalias(typ).(*types.Pointer)
	if ok {
		return pointer.Elem()
	}

	return typ
}

// customMarshal reports whether the type, or a pointer to it, owns its encoding.
func customMarshal(named *types.Named) bool {
	methods := types.NewMethodSet(types.NewPointer(named))

	for selection := range methods.Methods() {
		if slices.Contains(marshalerNames(), selection.Obj().Name()) {
			return true
		}
	}

	return false
}
