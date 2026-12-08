package main

import (
	"go/ast"
	"go/token"
	"maps"
	"slices"
	"strings"
)

const (
	absentMarker    = "lint:absent-is-error"
	admissionMarker = "Admission:"
	sessionMarker   = "Session:"
	handleType      = "Handle"
)

// adapterSuffixes are the names an exported adapter type of the root package may
// end in: a repository, a consumer-shaped store, and
// the unit and handle machinery around them.
//
//nolint:gochecknoglobals // a fixed lookup table, not mutable state
var adapterSuffixes = []string{
	"Repo",
	"Store",
	"Manager",
	"Database",
	"Factory",
	handleType,
	"Transactions",
	"Option",
	"Options",
	"Budget",
	"Observer",
	"Session",
}

// storageTags are the errorz values an adapter may build without a marker: the tags
// that say storage failed, not what a client is told.
//
//nolint:gochecknoglobals // a fixed lookup table, not mutable state
var storageTags = []string{"StorageFailure", "BackendFailure"}

// carrierDirs are the directories under the adapter root where a database carrier is
// built by literal: the two conversion directions, JSONB documents and a local pgconv.
//
//nolint:gochecknoglobals // a fixed lookup table, not mutable state
var carrierDirs = []string{"encode", "decode", "jsonb", "pgconv"}

// byHandNames are the methods that resolve the ambient unit without the handle.
//
//nolint:gochecknoglobals // a fixed lookup table, not mutable state
var byHandNames = []string{"DefaultTrOrDB", "TrOrDB"}

// dotImported are the packages whose selectors N2 reads and a dot import would hide.
//
//nolint:gochecknoglobals // a fixed lookup table, not mutable state
var dotImported = []string{pgxpoolPath, trmpgxPath, trmctxPath}

// executors are the method names that run SQL text, with the position of the statement
// among the arguments.
//
//nolint:gochecknoglobals // a fixed lookup table, not mutable state
var executors = map[string]int{"Query": 1, "QueryRow": 1, "Exec": 1}

// pgdoExecutors are the pgdo helpers that run SQL text, taking it after the client.
//
//nolint:gochecknoglobals // a fixed lookup table, not mutable state
var pgdoExecutors = []string{"Exec", "One", "Many", "OnePrimitive", "ManyPrimitive"}

// checkTypeNames is N1: an exported struct of the root package names its kind.
func checkTypeNames(files []*sourceFile) []string {
	var findings []string

	for _, file := range files {
		if file.inRoot() {
			findings = append(findings, unnamedStructs(file)...)
		}
	}

	return findings
}

func unnamedStructs(file *sourceFile) []string {
	var findings []string

	for _, typed := range typeSpecs(file.syntax) {
		_, isStruct := typed.Type.(*ast.StructType)
		if isStruct && typed.Name.IsExported() && !hasAdapterSuffix(typed.Name.Name) {
			findings = append(findings, "N1 "+file.position(typed)+": exported struct "+typed.Name.Name+
				" must end in "+strings.Join(adapterSuffixes, ", ")+"")
		}
	}

	return findings
}

// typeSpecs lists the type declarations of a file.
func typeSpecs(file *ast.File) []*ast.TypeSpec {
	var specs []*ast.TypeSpec

	for _, decl := range file.Decls {
		gen, isGen := decl.(*ast.GenDecl)
		if !isGen || gen.Tok != token.TYPE {
			continue
		}

		for _, spec := range gen.Specs {
			if typed, isType := spec.(*ast.TypeSpec); isType {
				specs = append(specs, typed)
			}
		}
	}

	return specs
}

func hasAdapterSuffix(name string) bool {
	return slices.ContainsFunc(adapterSuffixes, func(suffix string) bool { return strings.HasSuffix(name, suffix) })
}

// checkAmbientAccess is N2: the only pool is the one a handle constructor receives, and
// nobody resolves the ambient unit by hand.
func checkAmbientAccess(files []*sourceFile) []string {
	var findings []string

	docs := packageTypeDocs(files)

	for _, file := range files {
		if file.root == outboxRoot || file.inRoot() {
			findings = append(findings, ambientIn(file, docs[file.dir])...)
		}
	}

	return findings
}

func ambientIn(file *sourceFile, docs map[string][]string) []string {
	findings := dotImports(file)
	allowed := constructorParams(file, docs)
	findings = append(findings, providersWithPool(file)...)

	for _, selector := range nodesOf[*ast.SelectorExpr](file.syntax) {
		if finding := ambientFinding(file, selector, allowed); finding != "" {
			findings = append(findings, finding)
		}
	}

	return findings
}

// ambientFinding names what a selector does wrong, or returns "".
func ambientFinding(file *sourceFile, selector *ast.SelectorExpr, allowed map[*ast.SelectorExpr]bool) string {
	byHand := slices.Contains(byHandNames, selector.Sel.Name) ||
		file.selects(selector, trmpgxPath, "DefaultCtxGetter") ||
		file.selects(selector, trmpgxPath, "NewCtxGetter") ||
		file.selects(selector, trmpgxPath, "CtxGetter") ||
		file.selects(selector, trmctxPath, "DefaultManager")

	switch {
	case byHand:
		return "N2 " + file.position(selector) + ": " + selector.Sel.Name +
			" resolves the ambient unit by hand; use the handle's Client or TxClient"
	case !allowed[selector] && !file.selects(selector, pgxpoolPath, "Config") &&
		file.selects(selector, pgxpoolPath, ""):
		return "N2 " + file.position(selector) + ": pgxpool." + selector.Sel.Name +
			" outside a function that returns the Handle, a Session: type or a Trace callback"
	default:
		return ""
	}
}

// dotImports reports a dot import of the packages N2 reads, which would hide the
// selector it looks for.
func dotImports(file *sourceFile) []string {
	var findings []string

	for _, spec := range file.syntax.Imports {
		dotted := spec.Name != nil && spec.Name.Name == "."
		if dotted && slices.Contains(dotImported, strings.Trim(spec.Path.Value, "\"`")) {
			findings = append(findings, "N2 "+file.position(spec)+": dot import of "+spec.Path.Value+
				" hides the selectors this check reads")
		}
	}

	return findings
}

// constructorParams returns the pgxpool selectors that hold no pool: the parameter list
// of a top-level function named New…, where a pool crosses into the adapter once, and a
// Trace… callback of a pool tracer, which pgx calls with the pool and which keeps none.
func constructorParams(file *sourceFile, docs map[string][]string) map[*ast.SelectorExpr]bool {
	allowed := make(map[*ast.SelectorExpr]bool)

	for _, scope := range poolScopes(file, docs) {
		for _, selector := range nodesOf[*ast.SelectorExpr](scope) {
			allowed[selector] = true
		}
	}

	return allowed
}

// poolScopes lists the parts of a file where a pool type may be named: `Session:` types and
// the scope poolScope allows in each function.
func poolScopes(file *sourceFile, docs map[string][]string) []ast.Node {
	var scopes []ast.Node

	for _, typed := range typeSpecs(file.syntax) {
		if hasSession(docs[typed.Name.Name]) {
			scopes = append(scopes, typed)
		}
	}

	for _, decl := range file.syntax.Decls {
		fn, isFunc := decl.(*ast.FuncDecl)
		if !isFunc {
			continue
		}

		if scope := poolScope(file, fn, docs); scope != nil {
			scopes = append(scopes, scope)
		}
	}

	return scopes
}

// providersWithPool reports a Provide… function that takes a pool and builds a repository
// or store with it: the composition root builds the managers and handles from the pool, and
// a provider that builds a repository takes the Handle or tenancy database it was given.
func providersWithPool(file *sourceFile) []string {
	var findings []string

	for _, decl := range file.syntax.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil || fn.Recv != nil || !strings.HasPrefix(fn.Name.Name, "Provide") {
			continue
		}

		if takesPool(file, fn) && buildsRepository(fn) {
			findings = append(findings, "N2 "+file.position(fn)+": "+fn.Name.Name+
				" builds a repository from a pool; take the Handle or tenancy database the composition root built"+
				"")
		}
	}

	return findings
}

func takesPool(file *sourceFile, fn *ast.FuncDecl) bool {
	return slices.ContainsFunc(nodesOf[*ast.SelectorExpr](fn.Type.Params), func(selector *ast.SelectorExpr) bool {
		return file.selects(selector, pgxpoolPath, "Pool")
	})
}

// buildsRepository reports whether a function calls a constructor of a repository or store.
func buildsRepository(fn *ast.FuncDecl) bool {
	return slices.ContainsFunc(nodesOf[*ast.CallExpr](fn.Body), func(call *ast.CallExpr) bool {
		name := calleeName(call)

		return strings.HasPrefix(name, "New") && (strings.HasSuffix(name, "Repo") || strings.HasSuffix(name, "Store"))
	})
}

// poolScope is the part of a function where a pool type may be named, or nil.
func poolScope(file *sourceFile, fn *ast.FuncDecl, docs map[string][]string) ast.Node {
	switch {
	case hasSession(docLines(fn.Doc)) || hasSession(docs[recvTypeName(fn)]):
		return fn
	case fn.Recv != nil && strings.HasPrefix(fn.Name.Name, "Trace"):
		return fn
	case returnsHandle(file, fn) || returnsSession(fn, docs) || strings.HasPrefix(fn.Name.Name, "Provide"):
		return fn.Type.Params
	default:
		return nil
	}
}

// returnsSession reports whether a function returns a `Session:` type: its constructor is
// where the pool it pins arrives.
func returnsSession(fn *ast.FuncDecl, docs map[string][]string) bool {
	if fn.Type.Results == nil {
		return false
	}

	for _, result := range fn.Type.Results.List {
		expr := result.Type
		if star, isStar := expr.(*ast.StarExpr); isStar {
			expr = star.X
		}

		if ident, isIdent := expr.(*ast.Ident); isIdent && hasSession(docs[ident.Name]) {
			return true
		}
	}

	return false
}

// hasSession reports whether a doc says `Session:`, the marker of an adapter that pins a
// connection for longer than a unit and so holds the pool by design.
func hasSession(doc []string) bool {
	return slices.ContainsFunc(doc, func(line string) bool { return strings.HasPrefix(line, sessionMarker) })
}

// returnsHandle reports whether a function returns a txmanager.Handle or a tenancy
// database: the one kind of function a pool is handed to.
func returnsHandle(file *sourceFile, fn *ast.FuncDecl) bool {
	if fn.Type.Results == nil {
		return false
	}

	for _, result := range fn.Type.Results.List {
		expr := result.Type
		if star, isStar := expr.(*ast.StarExpr); isStar {
			expr = star.X
		}

		if name, ok := file.selectsSuffix(expr, "txmanager"); ok && name == handleType {
			return true
		}

		if name, ok := file.selectsSuffix(expr, "tenancy"); ok && strings.HasSuffix(name, "Database") {
			return true
		}
	}

	return false
}

// checkErrorzCodes is N3: an adapter names a client-visible code only where its method
// says the row's absence is the error, or where an atomic admission owns its boundary.
func checkErrorzCodes(files []*sourceFile) []string {
	var findings []string

	docs := packageTypeDocs(files)

	for _, file := range files {
		for _, decl := range file.syntax.Decls {
			if !declarationExempt(decl, docs[file.dir]) {
				findings = append(findings, errorzIn(file, decl)...)
			}
		}
	}

	return findings
}

// packageTypeDocs merges the type docs of every file of a directory, so a method in one
// file finds the doc of its type declared in another.
func packageTypeDocs(files []*sourceFile) map[string]map[string][]string {
	docs := make(map[string]map[string][]string)

	for _, file := range files {
		if docs[file.dir] == nil {
			docs[file.dir] = make(map[string][]string)
		}

		maps.Copy(docs[file.dir], typeDocs(file.syntax))
	}

	return docs
}

// errorzIn reports the errorz selectors of a declaration that are not storage tags.
func errorzIn(file *sourceFile, decl ast.Decl) []string {
	var findings []string

	for _, selector := range nodesOf[*ast.SelectorExpr](decl) {
		name, isErrorz := file.selectsSuffix(selector, "errorz")
		if isErrorz && !slices.Contains(storageTags, name) {
			findings = append(findings, "N3 "+file.position(selector)+": errorz."+name+
				" is a client-visible code; return a value and let the app map it, or mark the method"+
				" //lint:absent-is-error <reason>")
		}
	}

	return findings
}

// declarationExempt reports whether a declaration may name any errorz value: a function
// whose doc carries //lint:absent-is-error with a reason, or a method of an
// `// Admission:` type.
func declarationExempt(decl ast.Decl, docs map[string][]string) bool {
	fn, ok := decl.(*ast.FuncDecl)
	if !ok {
		return false
	}

	return hasMarker(docLines(fn.Doc), absentMarker) || isAdmission(docs[recvTypeName(fn)])
}

// isAdmission reports whether a type's doc says it owns an atomic admission.
func isAdmission(doc []string) bool {
	return slices.ContainsFunc(doc, func(line string) bool { return strings.HasPrefix(line, admissionMarker) })
}

// checkCarrierLiterals is N6: a pgtype carrier or uuid.NullUUID is written by literal
// only where conversions live, and a txmanager.Handle is never written by literal in
// production code at all.
func checkCarrierLiterals(files []*sourceFile) []string {
	var findings []string

	for _, file := range files {
		if !file.below(carrierDirs...) {
			findings = append(findings, carriersIn(file)...)
		}
	}

	return findings
}

// checkHandleLiterals is the second half of N6, over every tree that holds the
// Handle: a txmanager.Handle is never written by literal in production code.
func checkHandleLiterals(files []*sourceFile) []string {
	findings := make([]string, 0, len(files))

	for _, file := range files {
		findings = append(findings, handleLiteralsIn(file)...)
	}

	return findings
}

// handleLiteralsIn reports a txmanager.Handle composite literal. A zero Handle has no
// pool and no manager, so it compiles, passes review as "an empty value" and panics at
// the first query; the one constructor is txmanager.NewHandle, called where the pool is
// built. Tests, which are not read here, build a zero Handle on purpose to prove that
// panic.
func handleLiteralsIn(file *sourceFile) []string {
	var findings []string

	report := func(node ast.Node) {
		findings = append(findings, "N6 "+file.position(node)+": literal of txmanager.Handle in production code;"+
			" a zero Handle has no pool, build it with txmanager.NewHandle where the pool is built"+
			"")
	}

	for _, literal := range nodesOf[*ast.CompositeLit](file.syntax) {
		switch {
		case literal.Type == nil:
			// An elided element is reported by the literal that spells its type.
			continue
		case isHandleType(file, literal.Type):
			report(literal)
		case fixedArrayOfHandles(file, literal.Type):
			// [2]txmanager.Handle{} is two zero Handles whatever its elements say.
			report(literal)
		case elementIsHandle(file, literal.Type):
			for _, element := range literal.Elts {
				if elided := elidedLiteral(element); elided != nil {
					report(elided)
				}
			}
		default:
		}
	}

	return findings
}

// isHandleType reports whether an expression names txmanager.Handle, or a pointer to it.
func isHandleType(file *sourceFile, expr ast.Expr) bool {
	target := expr
	if star, ok := expr.(*ast.StarExpr); ok {
		target = star.X
	}

	name, ok := file.selectsSuffix(target, "txmanager")

	return ok && name == handleType
}

// fixedArrayOfHandles reports a fixed-size array type of Handles.
func fixedArrayOfHandles(file *sourceFile, expr ast.Expr) bool {
	array, ok := expr.(*ast.ArrayType)

	return ok && array.Len != nil && isHandleType(file, array.Elt)
}

// elementIsHandle reports whether a slice, array or map type holds Handles.
func elementIsHandle(file *sourceFile, expr ast.Expr) bool {
	switch typed := expr.(type) {
	case *ast.ArrayType:
		return isHandleType(file, typed.Elt)
	case *ast.MapType:
		return isHandleType(file, typed.Value)
	default:
		return false
	}
}

// elidedLiteral returns the element literal that leaves its type out (`{}` in
// `[]txmanager.Handle{{}}`, also as the value of a map entry), or nil.
func elidedLiteral(element ast.Expr) *ast.CompositeLit {
	value := element
	if pair, ok := element.(*ast.KeyValueExpr); ok {
		value = pair.Value
	}

	literal, ok := value.(*ast.CompositeLit)
	if !ok || literal.Type != nil {
		return nil
	}

	return literal
}

func carriersIn(file *sourceFile) []string {
	var findings []string

	for _, literal := range nodesOf[*ast.CompositeLit](file.syntax) {
		if literal.Type == nil {
			continue
		}

		if name, carrier := carrierType(file, literal.Type); carrier {
			findings = append(findings, "N6 "+file.position(literal)+": literal of "+name+
				" outside encode/, decode/, jsonb/ and pgconv; build it with pgconv")
		}
	}

	return findings
}

// carrierType reports whether a literal's type is a database carrier, or a slice or
// array or map of one, and names it.
func carrierType(file *sourceFile, expr ast.Expr) (string, bool) {
	switch typed := expr.(type) {
	case *ast.ArrayType:
		return carrierType(file, typed.Elt)
	case *ast.MapType:
		return carrierType(file, typed.Value)
	case *ast.SelectorExpr:
		return carrierSelector(file, typed)
	default:
		return "", false
	}
}

func carrierSelector(file *sourceFile, selector *ast.SelectorExpr) (string, bool) {
	switch {
	case file.selects(selector, pgtypePath, ""):
		return "pgtype." + selector.Sel.Name, true
	case file.selects(selector, uuidPath, "NullUUID"):
		return "uuid.NullUUID", true
	default:
		return "", false
	}
}

// checkInlineStatements is N8: a fixed statement lives in sql/ and is generated; a
// string literal handed to a query call is one that was never moved there.
func checkInlineStatements(files []*sourceFile) []string {
	var findings []string

	for _, file := range files {
		if file.inRoot() {
			findings = append(findings, inlineIn(file)...)
		}
	}

	return findings
}

func inlineIn(file *sourceFile) []string {
	var findings []string

	for _, call := range nodesOf[*ast.CallExpr](file.syntax) {
		if statement := statementArgument(file, call); statement != nil && isLiteralText(statement) {
			findings = append(findings, "N8 "+file.position(call)+
				": a fixed statement written as a string belongs in sql/ and sqlc")
		}
	}

	return findings
}

// statementArgument returns the argument of a call that carries SQL text, or nil.
func statementArgument(file *sourceFile, call *ast.CallExpr) ast.Expr {
	selector, ok := uninstantiated(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return nil
	}

	index, known := executors[selector.Sel.Name]
	if !known {
		index = -1
	}

	if helper, isPgdo := file.selectsSuffix(selector, "pgdo"); isPgdo {
		index = -1

		if slices.Contains(pgdoExecutors, helper) {
			index = 2
		}
	}

	if index < 0 || len(call.Args) <= index {
		return nil
	}

	return call.Args[index]
}

// uninstantiated strips the type arguments of a generic call, `pgdo.Many[Row]`.
func uninstantiated(fun ast.Expr) ast.Expr {
	switch typed := fun.(type) {
	case *ast.IndexExpr:
		return typed.X
	case *ast.IndexListExpr:
		return typed.X
	default:
		return fun
	}
}

// isLiteralText reports whether an expression is a string literal or a concatenation
// of them: text fixed at the call site, whatever it is later formatted with.
func isLiteralText(expr ast.Expr) bool {
	switch typed := expr.(type) {
	case *ast.BasicLit:
		return typed.Kind == token.STRING
	case *ast.BinaryExpr:
		return typed.Op == token.ADD && isLiteralText(typed.X) && isLiteralText(typed.Y)
	case *ast.ParenExpr:
		return isLiteralText(typed.X)
	default:
		return false
	}
}
