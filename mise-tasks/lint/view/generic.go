package main

import (
	"go/ast"
	"go/types"
	"strconv"

	"golang.org/x/tools/go/packages"
)

// Check C through generics. A generic function that serializes a value of its type
// parameter (`json.Marshal(resp)` with `resp R`) shows no view to the direct check, and
// the call that instantiates it with a type holding a view is where the view is
// serialized. The check therefore runs in two passes over the module's internal packages:
//
// Pass 1 records, for every generic function, which of its type parameters reach an
// encoding/json call through the fields json visits, directly or by being passed on as the
// type argument of another generic function whose parameter is recorded; it repeats until
// nothing changes. Pass 2 reports each instantiation whose type argument for a recorded
// parameter reaches a view type. Methods of generic types are not followed: their type
// parameters belong to the receiver, and the instantiation is the type's, not the call's.

// serializedParams maps a generic function to the indices of its type parameters that are
// serialized.
type serializedParams map[*types.Func]map[int]bool

// genericScan is one file of the module with its package.
type genericScan struct {
	pkg  *packages.Package
	file *ast.File
	name string
}

// scanFiles lists the production files of the module's non-view internal packages.
func scanFiles(pkgs []*packages.Package, module string) []genericScan {
	var out []genericScan

	for _, pkg := range pkgs {
		if !isInternal(pkg.PkgPath, module) || isView(pkg.PkgPath, module) {
			continue
		}

		for file, name := range production(pkg) {
			out = append(out, genericScan{pkg: pkg, file: file, name: name})
		}
	}

	return out
}

// collectSerialized is pass 1.
func collectSerialized(scans []genericScan) serializedParams {
	table := serializers()
	marked := serializedParams{}

	for changed := true; changed; {
		changed = false

		for _, scan := range scans {
			if markFile(scan, table, marked) {
				changed = true
			}
		}
	}

	return marked
}

// markFile records the serialized type parameters of the file's generic functions and
// reports whether the record grew.
func markFile(scan genericScan, table map[string]int, marked serializedParams) bool {
	grew := false

	for _, decl := range scan.file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if ok && markFunc(scan.pkg, fn, table, marked) {
			grew = true
		}
	}

	return grew
}

func markFunc(pkg *packages.Package, decl *ast.FuncDecl, table map[string]int, marked serializedParams) bool {
	object, ok := pkg.TypesInfo.Defs[decl.Name].(*types.Func)
	if !ok || decl.Body == nil {
		return false
	}

	signature, ok := object.Type().(*types.Signature)
	if !ok || signature.TypeParams().Len() == 0 {
		return false
	}

	grew := false

	ast.Inspect(decl.Body, func(node ast.Node) bool {
		call, isCall := node.(*ast.CallExpr)
		if isCall && markCall(pkg, object, signature, call, table, marked) {
			grew = true
		}

		return true
	})

	return grew
}

// markCall records the function's own type parameters that one call serializes.
func markCall(
	pkg *packages.Package, object *types.Func, signature *types.Signature, call *ast.CallExpr,
	table map[string]int, marked serializedParams,
) bool {
	grew := false

	for _, reached := range serializedTypes(pkg, call, table, marked) {
		for _, param := range paramsIn(reached, map[types.Type]bool{}) {
			if recordParam(object, signature, param, marked) {
				grew = true
			}
		}
	}

	return grew
}

// recordParam marks param as serialized when it is one of the function's own.
func recordParam(object *types.Func, signature *types.Signature, param *types.TypeParam, marked serializedParams) bool {
	for index := range signature.TypeParams().Len() {
		if marked[object][index] || signature.TypeParams().At(index) != param {
			continue
		}

		if marked[object] == nil {
			marked[object] = map[int]bool{}
		}

		marked[object][index] = true

		return true
	}

	return false
}

// serializedTypes is the static types a call hands to a serializer: the value argument of
// an encoding/json call, and the type arguments a generic callee serializes.
func serializedTypes(
	pkg *packages.Package,
	call *ast.CallExpr,
	table map[string]int,
	marked serializedParams,
) []types.Type {
	var out []types.Type

	index, known := table[calleeName(pkg, call)]
	if known && index < len(call.Args) {
		if typ := pkg.TypesInfo.TypeOf(call.Args[index]); typ != nil {
			out = append(out, typ)
		}
	}

	callee, arguments := instanceOf(pkg, call)
	for param := range marked[callee] {
		if arguments != nil && param < arguments.Len() {
			out = append(out, arguments.At(param))
		}
	}

	return out
}

// instanceOf resolves a call to the generic function it instantiates and the type arguments.
func instanceOf(pkg *packages.Package, call *ast.CallExpr) (*types.Func, *types.TypeList) {
	ident := calleeIdent(call.Fun)
	if ident == nil {
		return nil, nil
	}

	instance, ok := pkg.TypesInfo.Instances[ident]
	if !ok {
		return nil, nil
	}

	fn, ok := pkg.TypesInfo.Uses[ident].(*types.Func)
	if !ok {
		return nil, nil
	}

	return fn.Origin(), instance.TypeArgs
}

// calleeIdent is the identifier naming the called function, through an explicit
// instantiation.
func calleeIdent(fun ast.Expr) *ast.Ident {
	switch concrete := fun.(type) {
	case *ast.Ident:
		return concrete
	case *ast.SelectorExpr:
		return concrete.Sel
	case *ast.IndexExpr:
		return calleeIdent(concrete.X)
	case *ast.IndexListExpr:
		return calleeIdent(concrete.X)
	default:
		return nil
	}
}

// paramsIn lists the type parameters encoding/json would reach from typ.
func paramsIn(typ types.Type, seen map[types.Type]bool) []*types.TypeParam {
	if typ == nil || seen[typ] {
		return nil
	}

	seen[typ] = true

	return paramsInType(typ, seen)
}

func paramsInType(typ types.Type, seen map[types.Type]bool) []*types.TypeParam {
	switch concrete := typ.(type) {
	case *types.TypeParam:
		return []*types.TypeParam{concrete}
	case *types.Alias:
		return paramsIn(types.Unalias(concrete), seen)
	case *types.Named:
		if customMarshal(concrete) {
			return nil
		}

		return paramsIn(concrete.Underlying(), seen)
	case *types.Map:
		return append(paramsIn(concrete.Key(), seen), paramsIn(concrete.Elem(), seen)...)
	case *types.Struct:
		return paramsInStruct(concrete, seen)
	default:
		if elem, ok := elementOf(typ); ok {
			return paramsIn(elem, seen)
		}

		return nil
	}
}

func paramsInStruct(body *types.Struct, seen map[types.Type]bool) []*types.TypeParam {
	var out []*types.TypeParam

	for index := range body.NumFields() {
		if visited(body.Field(index), body.Tag(index)) {
			out = append(out, paramsIn(body.Field(index).Type(), seen)...)
		}
	}

	return out
}

// instantiationFindings is pass 2: an instantiation of a serializing generic function with a
// type that reaches a view.
func instantiationFindings(scans []genericScan, module string, marked serializedParams) []string {
	findings := make([]string, 0, len(scans))

	for _, scan := range scans {
		findings = append(findings, scanInstantiations(scan, module, marked)...)
	}

	return findings
}

func scanInstantiations(scan genericScan, module string, marked serializedParams) []string {
	escapes := escapeLines(scan.pkg, scan.file)

	var findings []string

	for ident, instance := range scan.pkg.TypesInfo.Instances {
		fn, ok := scan.pkg.TypesInfo.Uses[ident].(*types.Func)
		if !ok || scan.pkg.Fset.Position(ident.Pos()).Filename != scan.name {
			continue
		}

		for param := range marked[fn.Origin()] {
			arg := instance.TypeArgs.At(param)

			reached := reachesView(arg, module, map[types.Type]bool{})
			if reached != "" {
				findings = append(findings, instantiationFinding(scan, escapes, ident, fn, arg, reached)...)
			}
		}
	}

	return findings
}

func instantiationFinding(
	scan genericScan, escapes map[int]string, ident *ast.Ident, fn *types.Func, arg types.Type, reached string,
) []string {
	line := scan.pkg.Fset.Position(ident.Pos()).Line
	where := scan.name + ":" + strconv.Itoa(line)

	reason, marked := escapes[line]
	if !marked {
		return []string{where + ": " + fn.Name() + " is instantiated with " +
			types.TypeString(arg, types.RelativeTo(scan.pkg.Types)) + ", which reaches " + reached +
			", and serializes it with encoding/json: a stored or sent value is a snapshot or a wire type that owns" +
			" its fields, never a view (check C); `//lint:view <reason>` if it must stay"}
	}

	if reason == "" {
		return []string{where + ": `//" + escapeDirective + "` without a reason"}
	}

	return nil
}
