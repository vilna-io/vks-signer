package main

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/packages"
)

// reference is one use of a guarded object: the module-relative file it is
// in and its position.
type reference struct {
	rel      string
	position token.Position
	// direct is whether the use is the function operand of a call: a method
	// value or a method expression could be stored and called from anywhere.
	direct bool
}

func (r reference) String() string {
	return fmt.Sprintf("%s:%d", r.position.Filename, r.position.Line)
}

// source is one production file of a loaded package, with the signatures of
// the guarded methods its pass found.
type source struct {
	pkg        *packages.Package
	file       *ast.File
	rel        string
	signatures map[string][]*types.Signature
}

func (s source) at(pos token.Pos) string {
	position := s.pkg.Fset.Position(pos)

	return fmt.Sprintf("%s:%d", position.Filename, position.Line)
}

// references records every use of a guarded object in the file and returns
// a finding for each use of a decrypting binding function outside the
// adapter's restore file and for each call through an interface method that
// stands for a guarded one.
func (s source) references(refs map[object]map[string]reference) []string {
	var findings []string

	direct := s.directCalls()

	ast.Inspect(s.file, func(node ast.Node) bool {
		if ident, ok := node.(*ast.Ident); ok {
			findings = append(findings, s.referenceAt(ident, direct[ident], refs)...)
		}

		return true
	})

	return findings
}

// directCalls are the identifiers that name the function a call calls: a
// function, or a method selected on a value. A method expression,
// `(*T).Method(x)`, is not one.
func (s source) directCalls() map[*ast.Ident]bool {
	direct := map[*ast.Ident]bool{}

	ast.Inspect(s.file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}

		switch fun := ast.Unparen(call.Fun).(type) {
		case *ast.Ident:
			direct[fun] = true
		case *ast.SelectorExpr:
			selection, isSelection := s.pkg.TypesInfo.Selections[fun]
			if !isSelection || selection.Kind() == types.MethodVal {
				direct[fun.Sel] = true
			}
		default:
		}

		return true
	})

	return direct
}

// referenceAt records or judges the use of one identifier; direct says
// whether it is the function operand of a call.
func (s source) referenceAt(ident *ast.Ident, direct bool, refs map[object]map[string]reference) []string {
	used := s.pkg.TypesInfo.Uses[ident]

	key, ok := keyOf(used)
	if !ok {
		return nil
	}

	_, isGuarded := guarded[key]

	switch {
	case isGuarded:
		use := reference{rel: s.rel, position: s.pkg.Fset.Position(ident.Pos()), direct: direct}
		if refs[key] == nil {
			refs[key] = map[string]reference{}
		}

		refs[key][use.position.String()] = use

		return nil
	case s.rel != adapterRestoreFile && decryptingBinding(key):
		return []string{fmt.Sprintf("%s: %s decrypts or assembles key material; only %s may call it",
			s.at(ident.Pos()), key, adapterRestoreFile)}
	case interfaceMethod(used) && s.standsFor(used):
		return []string{fmt.Sprintf("%s: %s is called through an interface that stands for a guarded method",
			s.at(ident.Pos()), key.name)}
	default:
		return nil
	}
}

// misplaced returns a finding for every reference to a guarded object outside
// its file, for every one inside it that is not a direct call, and for every
// one after the first inside it.
func misplaced(refs map[object]map[string]reference) []string {
	findings := make([]string, 0, len(refs))

	for key, uses := range refs {
		findings = append(findings, misplacedUses(key, uses)...)
	}

	return findings
}

// misplacedUses judges the uses of one guarded object.
func misplacedUses(key object, uses map[string]reference) []string {
	allowed := guarded[key]

	var findings []string

	inside := make([]reference, 0, len(uses))

	for _, use := range uses {
		switch {
		case use.rel != allowed:
			findings = append(findings, fmt.Sprintf("%s: %s may be referenced only from %s", use, key, allowed))

			continue
		case !use.direct:
			findings = append(findings, fmt.Sprintf("%s: %s must be called directly in %s, not taken as a value",
				use, key, allowed))
		default:
		}

		inside = append(inside, use)
	}

	slices.SortFunc(inside, func(a, b reference) int { return a.position.Offset - b.position.Offset })

	for _, use := range inside[min(1, len(inside)):] {
		findings = append(findings, fmt.Sprintf("%s: %s is referenced more than once in %s", use, key, allowed))
	}

	return findings
}

// interfaceMethod reports whether obj is a method declared by an interface.
func interfaceMethod(obj types.Object) bool {
	fn, ok := obj.(*types.Func)
	if !ok {
		return false
	}

	recv := fn.Signature().Recv()

	return recv != nil && types.IsInterface(recv.Type())
}

// standsFor reports whether obj is a guarded method, or a method of the same
// name and an identical signature as one.
func (s source) standsFor(obj types.Object) bool {
	fn, ok := obj.(*types.Func)
	if !ok {
		return false
	}

	key, ok := keyOf(fn)
	if !ok {
		return false
	}

	if _, isGuarded := guarded[key]; isGuarded {
		return true
	}

	return slices.ContainsFunc(s.signatures[fn.Name()], func(signature *types.Signature) bool {
		return types.Identical(fn.Signature(), signature)
	})
}

// guardedSignatures returns the signatures of the guarded methods the
// packages and their imports declare, by name.
func guardedSignatures(pkgs []*packages.Package) map[string][]*types.Signature {
	byPath := typesByPath(pkgs)

	signatures := map[string][]*types.Signature{}

	for key := range guarded {
		if signature := methodSignature(byPath[key.pkg], key); signature != nil {
			signatures[key.name] = append(signatures[key.name], signature)
		}
	}

	return signatures
}

// typesByPath returns the packages and every package they import, by import
// path.
func typesByPath(pkgs []*packages.Package) map[string]*types.Package {
	byPath := map[string]*types.Package{}

	var visit func(pkg *types.Package)

	visit = func(pkg *types.Package) {
		if pkg == nil || byPath[pkg.Path()] != nil {
			return
		}

		byPath[pkg.Path()] = pkg
		for _, imported := range pkg.Imports() {
			visit(imported)
		}
	}

	for _, pkg := range pkgs {
		visit(pkg.Types)
	}

	return byPath
}

// methodSignature is the signature of the method key names in pkg; nil when
// pkg declares no such method.
func methodSignature(pkg *types.Package, key object) *types.Signature {
	if pkg == nil || key.recv == "" {
		return nil
	}

	named, ok := pkg.Scope().Lookup(key.recv).(*types.TypeName)
	if !ok {
		return nil
	}

	found, _, _ := types.LookupFieldOrMethod(named.Type(), true, pkg, key.name)

	fn, ok := found.(*types.Func)
	if !ok {
		return nil
	}

	return fn.Signature()
}

// methodSets returns a finding for every interface in the file, other than
// the declaration of a port, whose method set stands for a guarded method:
// a declaration, a literal, an embedding, a constraint or an instance of a
// generic interface, and the target of every type assertion and type switch
// case, the ports included.
func (s source) methodSets() []string {
	ports := s.portDeclarations()

	var findings []string

	ast.Inspect(s.file, func(node ast.Node) bool {
		findings = append(findings, s.methodSetAt(node, ports)...)

		return true
	})

	return findings
}

// methodSetAt returns the findings of one node of methodSets.
func (s source) methodSetAt(node ast.Node, ports map[ast.Node]bool) []string {
	switch current := node.(type) {
	case *ast.TypeSpec:
		if ports[current] {
			return nil
		}

		return s.holds(current.Pos(), s.pkg.TypesInfo.TypeOf(current.Name))
	case *ast.InterfaceType:
		if ports[current] {
			return nil
		}

		return s.holds(current.Pos(), s.pkg.TypesInfo.TypeOf(current))
	case *ast.TypeAssertExpr:
		return s.holds(current.Pos(), s.typeOf(current.Type))
	case *ast.TypeSwitchStmt:
		return s.caseTypes(current)
	case *ast.Ident:
		// An instance of a generic interface has the method set of its type
		// arguments, which its declaration does not show.
		if instance, isInstance := s.pkg.TypesInfo.Instances[current]; isInstance {
			return s.holds(current.Pos(), instance.Type)
		}

		return nil
	default:
		return nil
	}
}

// caseTypes returns the findings of a type switch's case types.
func (s source) caseTypes(node *ast.TypeSwitchStmt) []string {
	var findings []string

	for _, statement := range node.Body.List {
		clause, isClause := statement.(*ast.CaseClause)
		if !isClause {
			continue
		}

		for _, listed := range clause.List {
			findings = append(findings, s.holds(listed.Pos(), s.pkg.TypesInfo.TypeOf(listed))...)
		}
	}

	return findings
}

// portDeclarations are the type declarations of the transfer service's ports
// in the file and their interface literals.
func (s source) portDeclarations() map[ast.Node]bool {
	ports := map[ast.Node]bool{}

	for _, decl := range s.file.Decls {
		general, isGeneral := decl.(*ast.GenDecl)
		if !isGeneral {
			continue
		}

		for _, spec := range general.Specs {
			typeSpec, isType := spec.(*ast.TypeSpec)
			if !isType || !isPort(s.pkg.TypesInfo.Defs[typeSpec.Name]) {
				continue
			}

			ports[typeSpec] = true
			ports[typeSpec.Type] = true
		}
	}

	return ports
}

// isPort reports whether obj is one of the transfer service's ports.
func isPort(obj types.Object) bool {
	name, ok := obj.(*types.TypeName)

	return ok && name.Pkg() != nil && name.Pkg().Path() == transferPackage && slices.Contains(ports, name.Name())
}

// holds returns a finding when t is an interface whose method set stands for
// a guarded method.
func (s source) holds(pos token.Pos, t types.Type) []string {
	if t == nil || !types.IsInterface(t) {
		return nil
	}

	var findings []string

	for selection := range types.NewMethodSet(t).Methods() {
		if s.standsFor(selection.Obj()) {
			findings = append(
				findings,
				fmt.Sprintf("%s: an interface holding %s is named outside the transfer service's ports",
					s.at(pos), selection.Obj().Name()),
			)
		}
	}

	return findings
}

// keyOf names a function or method object; false for any other object.
func keyOf(obj types.Object) (object, bool) {
	fn, ok := obj.(*types.Func)
	if !ok || fn.Pkg() == nil {
		return object{pkg: "", recv: "", name: ""}, false
	}

	fn = fn.Origin()
	key := object{pkg: fn.Pkg().Path(), recv: "", name: fn.Name()}

	recv := fn.Signature().Recv()
	if recv == nil {
		return key, true
	}

	t := types.Unalias(recv.Type())
	if pointer, isPointer := t.(*types.Pointer); isPointer {
		t = types.Unalias(pointer.Elem())
	}

	if named, isNamed := t.(*types.Named); isNamed {
		key.recv = named.Origin().Obj().Name()
	} else {
		// A method of an interface literal: no table names it.
		key.recv = "interface"
	}

	return key, true
}

// decryptingBinding reports whether key is a function of the binding whose
// name marks it as decrypting or assembling key material.
func decryptingBinding(key object) bool {
	if key.pkg != bindingPackage || key.recv != "" {
		return false
	}

	return slices.ContainsFunc(bindingWords, func(word string) bool { return strings.Contains(key.name, word) })
}
