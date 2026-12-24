package main

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"slices"
)

// carried returns the guarded methods in the method set of t and of a
// pointer to t, promoted methods included.
func carried(t types.Type) []object {
	if t == nil {
		return nil
	}

	sets := []*types.MethodSet{types.NewMethodSet(t)}
	if _, isPointer := t.Underlying().(*types.Pointer); !isPointer && !types.IsInterface(t) {
		sets = append(sets, types.NewMethodSet(types.NewPointer(t)))
	}

	var found []object

	for _, set := range sets {
		for _, key := range guardedIn(set) {
			if !slices.Contains(found, key) {
				found = append(found, key)
			}
		}
	}

	return found
}

// guardedIn returns the guarded methods of set.
func guardedIn(set *types.MethodSet) []object {
	var found []object

	for selection := range set.Methods() {
		key, ok := keyOf(selection.Obj())
		if !ok {
			continue
		}

		if _, isGuarded := guarded[key]; isGuarded {
			found = append(found, key)
		}
	}

	return found
}

// leak returns a finding when a value of type from, carrying a guarded
// method, becomes a value of the interface type to that has a method of the
// same name.
func leak(where string, from, to types.Type) []string {
	if from == nil || to == nil || types.Identical(from, to) || !types.IsInterface(to) {
		return nil
	}

	if basic, isBasic := from.(*types.Basic); isBasic && basic.Kind() == types.UntypedNil {
		return nil
	}

	targets := types.NewMethodSet(to)

	var findings []string

	for _, method := range carried(from) {
		if !hasMethodNamed(targets, method.name) {
			continue
		}

		findings = append(findings, fmt.Sprintf("%s: %s carries %s and is converted to %s",
			where, types.TypeString(from, nil), method, types.TypeString(to, nil)))
	}

	return findings
}

// hasMethodNamed reports whether set holds a method of that name, exported or
// not.
func hasMethodNamed(set *types.MethodSet, name string) bool {
	for selection := range set.Methods() {
		if selection.Obj().Name() == name {
			return true
		}
	}

	return false
}

// conversions returns a finding for every conversion in the file that hands
// a guarded method to an interface, outside the providers' bodies and the
// test-world package.
func (s source) conversions() []string {
	if s.pkg.PkgPath == testWorld {
		return nil
	}

	var findings []string

	for _, decl := range s.file.Decls {
		if fn, isFunc := decl.(*ast.FuncDecl); isFunc && s.isProvider(fn) {
			continue
		}

		findings = append(findings, s.convertedIn(decl)...)
	}

	return findings
}

func (s source) isProvider(fn *ast.FuncDecl) bool {
	key, ok := keyOf(s.pkg.TypesInfo.Defs[fn.Name])

	return ok && slices.Contains(providers, key)
}

// convertedIn walks one declaration, keeping the results of the innermost
// function so that a return can be matched with them.
func (s source) convertedIn(decl ast.Decl) []string {
	var (
		findings []string
		results  []*types.Tuple
	)

	var visit func(node ast.Node) bool

	// within walks a function body with its results on top.
	within := func(signature types.Type, body *ast.BlockStmt) {
		results = append(results, resultsOf(signature))
		if body != nil {
			ast.Inspect(body, visit)
		}

		results = results[:len(results)-1]
	}

	visit = func(node ast.Node) bool {
		switch current := node.(type) {
		case *ast.FuncDecl:
			within(s.pkg.TypesInfo.TypeOf(current.Name), current.Body)

			return false
		case *ast.FuncLit:
			within(s.pkg.TypesInfo.TypeOf(current), current.Body)

			return false
		case *ast.ReturnStmt:
			if len(results) > 0 {
				findings = append(findings, s.assigned(current.Pos(), results[len(results)-1], current.Results)...)
			}
		default:
			findings = append(findings, s.convertedAt(node)...)
		}

		return true
	}

	ast.Inspect(decl, visit)

	return findings
}

// resultsOf is the results of a function type; nil for any other type.
func resultsOf(t types.Type) *types.Tuple {
	signature, ok := underlying(t).(*types.Signature)
	if !ok {
		return nil
	}

	return signature.Results()
}

// convertedAt returns the findings of one node that is not a function or a
// return.
func (s source) convertedAt(node ast.Node) []string {
	switch current := node.(type) {
	case ast.Stmt:
		return s.convertedByStatement(current)
	case ast.Expr:
		return s.convertedByExpression(current)
	case *ast.ValueSpec:
		return s.declared(current)
	default:
		return nil
	}
}

// convertedByStatement returns the findings of an assignment, a send or a
// type switch.
func (s source) convertedByStatement(statement ast.Stmt) []string {
	switch current := statement.(type) {
	case *ast.AssignStmt:
		targets := make([]types.Type, len(current.Lhs))
		for i, lhs := range current.Lhs {
			targets[i] = s.pkg.TypesInfo.TypeOf(lhs)
		}

		return s.assigned(current.Pos(), tuple(targets), current.Rhs)
	case *ast.SendStmt:
		channel, ok := underlying(s.pkg.TypesInfo.TypeOf(current.Chan)).(*types.Chan)
		if !ok {
			return nil
		}

		return leak(s.at(current.Pos()), s.pkg.TypesInfo.TypeOf(current.Value), channel.Elem())
	case *ast.TypeSwitchStmt:
		return s.typeSwitch(current)
	default:
		return nil
	}
}

// convertedByExpression returns the findings of a call, a composite literal,
// a map index, a type assertion or an instantiation.
func (s source) convertedByExpression(expression ast.Expr) []string {
	switch current := expression.(type) {
	case *ast.CallExpr:
		return s.call(current)
	case *ast.CompositeLit:
		return s.composite(current)
	case *ast.IndexExpr:
		mapping, ok := underlying(s.pkg.TypesInfo.TypeOf(current.X)).(*types.Map)
		if !ok {
			return nil
		}

		return leak(s.at(current.Pos()), s.pkg.TypesInfo.TypeOf(current.Index), mapping.Key())
	case *ast.TypeAssertExpr:
		return leak(s.at(current.Pos()), s.pkg.TypesInfo.TypeOf(current.X), s.typeOf(current.Type))
	case *ast.Ident:
		return s.instance(current)
	default:
		return nil
	}
}

// typeOf is the type of an expression that may be absent.
func (s source) typeOf(expr ast.Expr) types.Type {
	if expr == nil {
		return nil
	}

	return s.pkg.TypesInfo.TypeOf(expr)
}

func underlying(t types.Type) types.Type {
	if t == nil {
		return nil
	}

	return t.Underlying()
}

// tuple makes a tuple of unnamed values of the types in list.
func tuple(list []types.Type) *types.Tuple {
	out := make([]*types.Var, len(list))
	for i, t := range list {
		out[i] = types.NewVar(token.NoPos, nil, "", t)
	}

	return types.NewTuple(out...)
}

// declared matches the values of a declaration that names a type with it.
func (s source) declared(spec *ast.ValueSpec) []string {
	if spec.Type == nil {
		return nil
	}

	target := s.pkg.TypesInfo.TypeOf(spec.Type)
	targets := make([]types.Type, len(spec.Names))

	for i := range targets {
		targets[i] = target
	}

	return s.assigned(spec.Pos(), tuple(targets), spec.Values)
}

// assigned matches values with the types they are assigned to: one value per
// target, or one call whose results are the targets.
func (s source) assigned(pos token.Pos, targets *types.Tuple, values []ast.Expr) []string {
	if targets == nil {
		return nil
	}

	sources := s.valueTypes(values)
	if len(sources) != targets.Len() {
		return nil
	}

	var findings []string

	for i, from := range sources {
		findings = append(findings, leak(s.at(pos), from, targets.At(i).Type())...)
	}

	return findings
}

// valueTypes lists the types of values, expanding a single call with several
// results.
func (s source) valueTypes(values []ast.Expr) []types.Type {
	if len(values) == 1 {
		if results, isTuple := s.pkg.TypesInfo.TypeOf(values[0]).(*types.Tuple); isTuple {
			out := make([]types.Type, results.Len())
			for i := range out {
				out[i] = results.At(i).Type()
			}

			return out
		}
	}

	out := make([]types.Type, len(values))
	for i, value := range values {
		out[i] = s.pkg.TypesInfo.TypeOf(value)
	}

	return out
}

// call matches a call's arguments with its parameters, and an explicit
// conversion's operand with its type.
func (s source) call(call *ast.CallExpr) []string {
	callee, ok := s.pkg.TypesInfo.Types[call.Fun]
	if !ok {
		return nil
	}

	if callee.IsType() {
		if len(call.Args) != 1 {
			return nil
		}

		return leak(s.at(call.Pos()), s.pkg.TypesInfo.TypeOf(call.Args[0]), callee.Type)
	}

	signature, ok := underlying(callee.Type).(*types.Signature)
	if !ok {
		return nil
	}

	var findings []string

	for i, from := range s.valueTypes(call.Args) {
		findings = append(findings, leak(s.at(call.Pos()), from, parameter(signature, i, call.Ellipsis))...)
	}

	return findings
}

// parameter is the type the i-th argument of a call is assigned to: the
// element of a variadic parameter unless the call spreads a slice into it at
// ellipsis. Nil when there is none.
func parameter(signature *types.Signature, i int, ellipsis token.Pos) types.Type {
	params := signature.Params()
	last := params.Len() - 1

	if i < last || !signature.Variadic() {
		if i > last {
			return nil
		}

		return params.At(i).Type()
	}

	if ellipsis.IsValid() {
		return nil
	}

	slice, isSlice := params.At(last).Type().Underlying().(*types.Slice)
	if !isSlice {
		return nil
	}

	return slice.Elem()
}

// composite matches a composite literal's elements with the fields, elements
// or keys they become.
func (s source) composite(literal *ast.CompositeLit) []string {
	shape := underlying(s.pkg.TypesInfo.TypeOf(literal))
	if pointer, isPointer := shape.(*types.Pointer); isPointer {
		shape = pointer.Elem().Underlying()
	}

	var findings []string

	for i, element := range literal.Elts {
		value, key := element, ast.Expr(nil)
		if pair, isPair := element.(*ast.KeyValueExpr); isPair {
			value, key = pair.Value, pair.Key
		}

		where := s.at(element.Pos())
		findings = append(findings, leak(where, s.pkg.TypesInfo.TypeOf(value), s.elementTarget(shape, key, i))...)

		if mapping, isMap := shape.(*types.Map); isMap && key != nil {
			findings = append(findings, leak(where, s.pkg.TypesInfo.TypeOf(key), mapping.Key())...)
		}
	}

	return findings
}

// elementTarget is the type the i-th element of a literal of shape becomes:
// a field, an element or a map's value.
func (s source) elementTarget(shape types.Type, key ast.Expr, index int) types.Type {
	switch literal := shape.(type) {
	case *types.Struct:
		field := s.field(literal, key, index)
		if field == nil {
			return nil
		}

		return field.Type()
	case *types.Slice:
		return literal.Elem()
	case *types.Array:
		return literal.Elem()
	case *types.Map:
		return literal.Elem()
	default:
		return nil
	}
}

// field is the struct field an element of a literal sets: by its key, or by
// its position when the literal names none.
func (s source) field(shape *types.Struct, key ast.Expr, index int) *types.Var {
	if ident, isIdent := key.(*ast.Ident); isIdent {
		if field, isField := s.pkg.TypesInfo.Uses[ident].(*types.Var); isField {
			return field
		}

		return nil
	}

	if index < shape.NumFields() {
		return shape.Field(index)
	}

	return nil
}

// typeSwitch matches a type switch's subject with every interface type its
// cases name.
func (s source) typeSwitch(node *ast.TypeSwitchStmt) []string {
	var subject ast.Expr

	switch assign := node.Assign.(type) {
	case *ast.ExprStmt:
		subject = assign.X
	case *ast.AssignStmt:
		if len(assign.Rhs) == 1 {
			subject = assign.Rhs[0]
		}
	default:
		return nil
	}

	asserted, ok := subject.(*ast.TypeAssertExpr)
	if !ok {
		return nil
	}

	from := s.pkg.TypesInfo.TypeOf(asserted.X)

	var findings []string

	for _, statement := range node.Body.List {
		clause, isClause := statement.(*ast.CaseClause)
		if !isClause {
			continue
		}

		for _, listed := range clause.List {
			findings = append(findings, leak(s.at(listed.Pos()), from, s.pkg.TypesInfo.TypeOf(listed))...)
		}
	}

	return findings
}

// instance matches the type arguments of an instantiation named by ident
// with the constraints of the type parameters they stand for.
func (s source) instance(ident *ast.Ident) []string {
	instance, isInstance := s.pkg.TypesInfo.Instances[ident]
	if !isInstance {
		return nil
	}

	params := typeParams(s.pkg.TypesInfo.Uses[ident])
	if params == nil || params.Len() != instance.TypeArgs.Len() {
		return nil
	}

	var findings []string

	for i := range params.Len() {
		findings = append(findings, leak(s.at(ident.Pos()), instance.TypeArgs.At(i), params.At(i).Constraint())...)
	}

	return findings
}

// typeParams is the type parameters of a generic function or type.
func typeParams(generic types.Object) *types.TypeParamList {
	switch declared := generic.(type) {
	case *types.Func:
		return declared.Origin().Signature().TypeParams()
	case *types.TypeName:
		if named, isNamed := types.Unalias(declared.Type()).(*types.Named); isNamed {
			return named.Origin().TypeParams()
		}

		return nil
	default:
		return nil
	}
}
