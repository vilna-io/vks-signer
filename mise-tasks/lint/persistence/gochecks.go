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
)

// adapterSuffixes are the names an exported adapter type of the root package may
// end in: a repository, a consumer-shaped store, and the unit and handle machinery
// around them.
//
//nolint:gochecknoglobals // a fixed lookup table, not mutable state
var adapterSuffixes = []string{"Repo", "Store", "Manager", "Database", "Factory", "Handle", "Transactions"}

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
				" must end in Repo, Store, Manager, Database, Factory, Handle or Transactions")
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

	for _, file := range files {
		if file.root == outboxRoot || file.inRoot() {
			findings = append(findings, ambientIn(file)...)
		}
	}

	return findings
}

func ambientIn(file *sourceFile) []string {
	findings := dotImports(file)
	allowed := constructorParams(file)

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
			" outside a handle constructor's parameters"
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
func constructorParams(file *sourceFile) map[*ast.SelectorExpr]bool {
	allowed := make(map[*ast.SelectorExpr]bool)

	for _, decl := range file.syntax.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}

		if scope := poolScope(fn); scope != nil {
			for _, selector := range nodesOf[*ast.SelectorExpr](scope) {
				allowed[selector] = true
			}
		}
	}

	return allowed
}

// poolScope is the part of a function where a pool type may be named, or nil.
func poolScope(fn *ast.FuncDecl) ast.Node {
	switch {
	case fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "New"):
		return fn.Type.Params
	case fn.Recv != nil && strings.HasPrefix(fn.Name.Name, "Trace"):
		return fn
	default:
		return nil
	}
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
// only where conversions live.
func checkCarrierLiterals(files []*sourceFile) []string {
	var findings []string

	for _, file := range files {
		if !file.below(carrierDirs...) {
			findings = append(findings, carriersIn(file)...)
		}
	}

	return findings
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
