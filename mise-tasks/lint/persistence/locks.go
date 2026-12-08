package main

import (
	"go/ast"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/gokern/werr/v2"
)

const (
	txClientName       = "TxClient"
	untraceable        = "takes a client this check cannot trace to TxClient(ctx) or a strict Client(ctx)"
	strictClientMarker = "lint:strict-client"
	maxCoreDepth       = 8
)

var (
	queryName = regexp.MustCompile(`(?im)^--\s*name:\s*(\w+)\s+:\w+`)
	// rowLock matches the locking clauses of a SELECT: FOR UPDATE, FOR NO KEY UPDATE,
	// FOR SHARE and FOR KEY SHARE, each with or without NOWAIT or SKIP LOCKED.
	rowLock = regexp.MustCompile(`(?i)\bFOR\s+(NO\s+KEY\s+UPDATE|UPDATE|KEY\s+SHARE|SHARE)\b`)
	// advisoryLock matches the transaction-scoped advisory lock functions.
	advisoryLock = regexp.MustCompile(`(?i)\bpg_(try_)?advisory_xact_lock(_shared)?\s*\(`)
	// writingCTE matches a common table expression that modifies data, with or without
	// MATERIALIZED: the statement around it is one atomic unit.
	writingCTE = regexp.MustCompile(`(?is)\bAS\s+(NOT\s+)?(MATERIALIZED\s*)?\(\s*(UPDATE|DELETE|INSERT)\b`)
	// topVerb matches the verbs a statement can be.
	topVerb = regexp.MustCompile(`(?i)\b(SELECT|UPDATE|DELETE|INSERT)\b`)
)

// readLockQueries returns the sqlc queries of sql/*.sql that take a lock a unit must
// hold: a locking SELECT, or a call of a transaction advisory lock. A single-statement
// claim (UPDATE … WHERE id IN (SELECT … FOR UPDATE SKIP LOCKED)) is atomic and not one.
func readLockQueries(root string) (map[string]string, error) {
	pattern := filepath.Join(root, filepath.FromSlash(persistenceRoot), "sql", "*.sql")

	paths, err := filepath.Glob(pattern)
	if err != nil {
		return nil, werr.Wrapf(err, "glob %s", pattern)
	}

	locks := make(map[string]string)

	for _, file := range paths {
		// #nosec G304 -- Paths come from a glob of the repository's own sql directory.
		source, readErr := os.ReadFile(file)
		if readErr != nil {
			return nil, werr.Wrapf(errUnreadable, "read %s: %v", file, readErr)
		}

		for name, body := range splitQueries(string(source)) {
			if reason := lockReason(body); reason != "" {
				locks[name] = reason
			}
		}
	}

	return locks, nil
}

// splitQueries cuts a sqlc query file at its `-- name:` lines.
func splitQueries(source string) map[string]string {
	matches := queryName.FindAllStringSubmatchIndex(source, -1)
	queries := make(map[string]string, len(matches))

	for index, match := range matches {
		end := len(source)
		if index+1 < len(matches) {
			end = matches[index+1][0]
		}

		queries[source[match[2]:match[3]]] = source[match[1]:end]
	}

	return queries
}

// lockReason names why a query needs a unit, or returns "" when it does not.
func lockReason(body string) string {
	text := stripSQLComments(body)

	if advisoryLock.MatchString(text) {
		return "an advisory lock"
	}

	if rowLock.MatchString(text) && locksOutsideOneStatement(text) {
		return "a locking SELECT"
	}

	return ""
}

// locksOutsideOneStatement reports whether a statement with a row-locking clause locks as a
// read: its main verb is SELECT, and the lock is not inside a data-modifying CTE that makes
// the claim one atomic statement. `UPDATE … WHERE id IN (SELECT … FOR UPDATE SKIP LOCKED)`,
// `INSERT … SELECT … FOR UPDATE` and `WITH c AS MATERIALIZED (UPDATE …) SELECT …` are
// atomic; `WITH a AS (INSERT …) SELECT … FOR UPDATE` returns a locked row.
func locksOutsideOneStatement(text string) bool {
	if mainVerb(text) != "SELECT" {
		return false
	}

	if !writingCTE.MatchString(text) {
		return true
	}

	for _, match := range rowLock.FindAllStringIndex(text, -1) {
		if parenDepth(text[:match[0]]) == 0 {
			return true
		}
	}

	return false
}

// mainVerb is the first statement verb written outside every parenthesis: the verb of the
// statement itself, after any WITH list.
func mainVerb(text string) string {
	for _, match := range topVerb.FindAllStringIndex(text, -1) {
		if parenDepth(text[:match[0]]) == 0 {
			return strings.ToUpper(text[match[0]:match[1]])
		}
	}

	return ""
}

// parenDepth is the number of parentheses open at the end of text.
func parenDepth(text string) int {
	return strings.Count(text, "(") - strings.Count(text, ")")
}

// stripSQLComments removes `--` comments, which may mention what they do not run.
func stripSQLComments(text string) string {
	lines := strings.Split(text, "\n")

	for index, line := range lines {
		lines[index], _, _ = strings.Cut(line, "--")
	}

	return strings.Join(lines, "\n")
}

// unitState says whether a call is written inside a closure handed to the adapter's own
// Do, which opens a unit that commits when the method returns.
type unitState int

const (
	callerUnit unitState = iota
	ownUnit
)

// lockScan is one run of N4 over the root package's files.
type lockScan struct {
	locks   map[string]string
	structs map[string]*ast.StructType
	docs    map[string][]string
	funcs   []*scannedFunc
	files   []*sourceFile
	// forwarders are the helpers found to hand a parameter to a lock query, by name and
	// parameter position: their callers are the ones that choose the client.
	forwarders map[coreArgument]bool
	findings   map[string]bool
	// declared are the names of the root package's own functions: a call of one of them is
	// that function, even when a sqlc query shares its name.
	declared map[string]bool
	// visiting are the accessors being judged, so a recursive one ends.
	visiting map[string]bool
}

// scannedFunc is a function or method with the file it was declared in.
type scannedFunc struct {
	file *sourceFile
	decl *ast.FuncDecl
}

// coreArgument is one parameter of a helper that receives the client its caller chose.
type coreArgument struct {
	name  string
	index int
}

// clientVerdict is what the expression handed to a lock query turns out to be.
type clientVerdict struct {
	// problem is the finding text, or "" when the client is a unit this call requires.
	problem string
	// param is the index of the enclosing function's parameter the client is, or -1.
	param int
}

// checkLockClients is N4: a lock is taken on a client that fails without a unit, and
// the method that takes it never opens the unit itself.
func checkLockClients(files []*sourceFile, locks map[string]string) []string {
	if len(locks) == 0 {
		return nil
	}

	scan := newLockScan(files, locks)

	for changed := true; changed; {
		before := len(scan.forwarders)

		scan.pass()

		changed = len(scan.forwarders) != before
	}

	findings := make([]string, 0, len(scan.findings))
	for finding := range scan.findings {
		findings = append(findings, finding)
	}

	return findings
}

func newLockScan(files []*sourceFile, locks map[string]string) *lockScan {
	scan := &lockScan{
		locks:      locks,
		structs:    make(map[string]*ast.StructType),
		docs:       make(map[string][]string),
		funcs:      nil,
		files:      nil,
		forwarders: make(map[coreArgument]bool),
		findings:   make(map[string]bool),
		declared:   make(map[string]bool),
		visiting:   make(map[string]bool),
	}

	for _, file := range files {
		if file.inRoot() {
			scan.files = append(scan.files, file)
			scan.index(file)
		}
	}

	return scan
}

// pass visits every function once; a forwarder found in it makes the next pass check
// the callers of that helper.
func (s *lockScan) pass() {
	for _, fn := range s.funcs {
		if !isAdmission(s.docs[recvTypeName(fn.decl)]) {
			s.walk(fn, fn.decl.Body, callerUnit)
		}
	}
}

// index records the root package's struct types, their docs and its functions.
func (s *lockScan) index(file *sourceFile) {
	for _, typed := range typeSpecs(file.syntax) {
		if structure, isStruct := typed.Type.(*ast.StructType); isStruct {
			s.structs[typed.Name.Name] = structure
		}
	}

	for _, decl := range file.syntax.Decls {
		if fn, isFunc := decl.(*ast.FuncDecl); isFunc && fn.Body != nil {
			s.funcs = append(s.funcs, &scannedFunc{file: file, decl: fn})
			s.declared[fn.Name.Name] = true
		}
	}

	maps.Copy(s.docs, typeDocs(file.syntax))
}

// walk visits the calls under node; the closures a unit-opening call receives are
// visited as inside the unit.
func (s *lockScan) walk(fn *scannedFunc, node ast.Node, state unitState) {
	ast.Inspect(node, func(child ast.Node) bool {
		call, ok := child.(*ast.CallExpr)
		if !ok {
			return true
		}

		s.call(fn, call, state)

		if !isUnitOpener(call) {
			return true
		}

		s.walkOpener(fn, call, state)

		return false
	})
}

// walkOpener visits the arguments of a unit-opening call: a closure runs inside the
// unit it opens, anything else where the call is.
func (s *lockScan) walkOpener(fn *scannedFunc, call *ast.CallExpr, state unitState) {
	for _, arg := range call.Args {
		if literal, isLiteral := arg.(*ast.FuncLit); isLiteral {
			s.walk(fn, literal.Body, ownUnit)
		} else {
			s.walk(fn, arg, state)
		}
	}
}

// isUnitOpener reports whether the call opens a unit around its closure argument.
func isUnitOpener(call *ast.CallExpr) bool {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}

	return slices.Contains([]string{"Do", "DoWithSettings", "DoConsistentRead", "DoOutermost"}, selector.Sel.Name)
}

// call checks one call: a lock query directly, or a helper found to pass its client
// on to one.
func (s *lockScan) call(fn *scannedFunc, call *ast.CallExpr, state unitState) {
	name := calleeName(call)
	if name == "" {
		return
	}

	if reason, isLock := s.locks[name]; isLock && len(call.Args) >= 2 && !s.callsOwnMethod(fn, call, name) {
		s.verdict(fn, call, call.Args[1], "query "+name+" ("+reason+")", state)

		return
	}

	for forwarder := range s.forwarders {
		if forwarder.name == name && forwarder.index < len(call.Args) {
			s.verdict(fn, call, call.Args[forwarder.index], "helper "+name, state)
		}
	}
}

// callsOwnMethod reports whether the call is the root package's own function of that
// name: a bare call, or a call on the enclosing method's own receiver. A call through a
// field or another value (`r.sql.X`, `queries.X`) is still the query.
func (s *lockScan) callsOwnMethod(fn *scannedFunc, call *ast.CallExpr, name string) bool {
	if !s.declared[name] {
		return false
	}

	switch typed := call.Fun.(type) {
	case *ast.Ident:
		return true
	case *ast.SelectorExpr:
		receiver, ok := typed.X.(*ast.Ident)

		return ok && receiver.Name == receiverName(fn.decl)
	default:
		return false
	}
}

// receiverName is the name of a method's receiver, or "".
func receiverName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 || len(fn.Recv.List[0].Names) == 0 {
		return ""
	}

	return fn.Recv.List[0].Names[0].Name
}

// calleeName is the name a call is made by, whatever its receiver.
func calleeName(call *ast.CallExpr) string {
	switch typed := call.Fun.(type) {
	case *ast.SelectorExpr:
		return typed.Sel.Name
	case *ast.Ident:
		return typed.Name
	default:
		return ""
	}
}

// verdict classifies the client argument of a lock call and records the finding, or
// registers the parameter it forwards so the helper's callers are checked in turn.
func (s *lockScan) verdict(fn *scannedFunc, call *ast.CallExpr, client ast.Expr, what string, state unitState) {
	result := s.classify(fn, client, state)

	switch {
	case result.problem != "":
		s.findings["N4 "+fn.file.position(call)+": "+what+" "+result.problem+""] = true
	case result.param >= 0:
		s.forwarders[coreArgument{name: fn.decl.Name.Name, index: result.param}] = true
	default:
	}
}

// classify decides what a client expression is.
func (s *lockScan) classify(fn *scannedFunc, expr ast.Expr, state unitState) clientVerdict {
	switch typed := unparen(expr).(type) {
	case *ast.CallExpr:
		return s.classifyAccessor(fn, typed, state)
	case *ast.Ident:
		return s.classifyIdent(fn, typed, state)
	case *ast.SelectorExpr:
		return s.classifyField(fn, typed)
	default:
		return clientVerdict{problem: untraceable, param: -1}
	}
}

// classifyAccessor decides what a call that yields the client is.
func (s *lockScan) classifyAccessor(fn *scannedFunc, call *ast.CallExpr, state unitState) clientVerdict {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return clientVerdict{problem: untraceable, param: -1}
	}

	switch {
	case selector.Sel.Name != txClientName && selector.Sel.Name != "Client":
		return s.classifyWrapper(selector.Sel.Name, state)
	case state == ownUnit:
		return clientVerdict{
			problem: "runs inside the adapter's own Do: the unit commits when the method returns and the lock is gone",
			param:   -1,
		}
	case selector.Sel.Name == txClientName:
		return clientVerdict{problem: "", param: -1}
	case !s.strict(recvTypeName(fn.decl), 0):
		return clientVerdict{
			problem: "takes Client(ctx) of a handle that falls back to the pool; use TxClient(ctx)",
			param:   -1,
		}
	default:
		return clientVerdict{problem: "", param: -1}
	}
}

// classifyWrapper follows an accessor other than TxClient and Client: a function of the
// package whose returned client is itself one of them.
func (s *lockScan) classifyWrapper(name string, state unitState) clientVerdict {
	if s.visiting[name] {
		// A self-recursive or mutually recursive accessor: the other returns decide.
		return clientVerdict{problem: "", param: -1}
	}

	s.visiting[name] = true
	defer delete(s.visiting, name)

	for _, candidate := range s.funcs {
		if candidate.decl.Name.Name != name {
			continue
		}

		return s.classifyReturns(candidate, state)
	}

	return clientVerdict{problem: untraceable, param: -1}
}

// classifyReturns judges an accessor by every client it can return: the first problem wins,
// and an accessor that returns nothing this check can read is untraceable.
func (s *lockScan) classifyReturns(candidate *scannedFunc, state unitState) clientVerdict {
	returns := 0

	for _, ret := range nodesOf[*ast.ReturnStmt](candidate.decl.Body) {
		if len(ret.Results) != 1 {
			continue
		}

		returns++

		if verdict := s.classify(candidate, ret.Results[0], state); verdict.problem != "" {
			return verdict
		}
	}

	if returns == 0 {
		return clientVerdict{problem: untraceable, param: -1}
	}

	return clientVerdict{problem: "", param: -1}
}

// classifyField accepts a client held in a field of the enclosing receiver when the
// receiver's type says it exists inside one unit (`Unit:` in its doc): such a value is
// built from the unit's own client.
func (s *lockScan) classifyField(fn *scannedFunc, selector *ast.SelectorExpr) clientVerdict {
	receiver, ok := selector.X.(*ast.Ident)
	if ok && receiver.Name == receiverName(fn.decl) && hasUnitMarker(s.docs[recvTypeName(fn.decl)]) {
		return clientVerdict{problem: "", param: -1}
	}

	return clientVerdict{problem: untraceable, param: -1}
}

// hasUnitMarker reports whether a type's doc says `Unit:`.
func hasUnitMarker(doc []string) bool {
	return slices.ContainsFunc(doc, func(line string) bool { return strings.HasPrefix(line, "Unit:") })
}

// classifyIdent follows a client held in a variable to its assignment, or to the
// parameter of a helper whose callers are then checked.
func (s *lockScan) classifyIdent(fn *scannedFunc, ident *ast.Ident, state unitState) clientVerdict {
	if index := paramIndex(fn.decl, ident.Name); index >= 0 {
		return clientVerdict{problem: "", param: index}
	}

	if assigned := assignedValue(fn.decl, ident.Name); assigned != nil {
		return s.classify(fn, assigned, state)
	}

	if s.closureParam(fn.decl, ident.Name) {
		return clientVerdict{problem: "", param: -1}
	}

	return clientVerdict{problem: untraceable, param: -1}
}

// strict reports whether a type's Client(ctx) fails without a unit: it embeds a
// tenancy handle, or says so with //lint:strict-client <reason>.
func (s *lockScan) strict(typeName string, depth int) bool {
	if depth > maxCoreDepth {
		return false
	}

	if hasMarker(s.docs[typeName], strictClientMarker) {
		return true
	}

	structure, ok := s.structs[typeName]
	if !ok {
		return false
	}

	for _, field := range structure.Fields.List {
		if len(field.Names) == 0 && s.embeddedStrict(field.Type, depth) {
			return true
		}
	}

	return false
}

// embeddedStrict reports whether an embedded field is a tenancy handle or a local type
// that embeds one.
func (s *lockScan) embeddedStrict(expr ast.Expr, depth int) bool {
	if star, isStar := expr.(*ast.StarExpr); isStar {
		return s.embeddedStrict(star.X, depth)
	}

	switch typed := expr.(type) {
	case *ast.Ident:
		return s.strict(typed.Name, depth+1)
	case *ast.SelectorExpr:
		return slices.ContainsFunc(s.files, func(file *sourceFile) bool {
			_, found := file.selectsSuffix(typed, "tenancy")

			return found
		})
	default:
		return false
	}
}

func unparen(expr ast.Expr) ast.Expr {
	if paren, ok := expr.(*ast.ParenExpr); ok {
		return unparen(paren.X)
	}

	return expr
}

// paramIndex returns the position of the named parameter of fn, not counting the
// receiver, or -1.
func paramIndex(fn *ast.FuncDecl, name string) int {
	index := 0

	for _, field := range fn.Type.Params.List {
		for _, ident := range field.Names {
			if ident.Name == name {
				return index
			}

			index++
		}
	}

	return -1
}

// closureParam reports whether name is a parameter of a function literal in fn that a helper
// of this package calls with a client it took from TxClient: that client is the helper's unit.
// A literal handed to a function outside the package (a transaction helper of the driver)
// opens a unit this adapter owns, which commits on return, so it is not accepted.
func (s *lockScan) closureParam(fn *ast.FuncDecl, name string) bool {
	for _, call := range nodesOf[*ast.CallExpr](fn.Body) {
		for _, arg := range call.Args {
			literal, isLiteral := arg.(*ast.FuncLit)
			if isLiteral && literalTakes(literal, name) && s.helperTakesUnit(calleeName(call)) {
				return true
			}
		}
	}

	return false
}

func literalTakes(literal *ast.FuncLit, name string) bool {
	for _, field := range literal.Type.Params.List {
		for _, ident := range field.Names {
			if ident.Name == name {
				return true
			}
		}
	}

	return false
}

// helperTakesUnit reports whether a function of the package resolves the unit's client with
// TxClient.
func (s *lockScan) helperTakesUnit(name string) bool {
	for _, candidate := range s.funcs {
		if candidate.decl.Name.Name != name {
			continue
		}

		for _, selector := range nodesOf[*ast.SelectorExpr](candidate.decl.Body) {
			if selector.Sel.Name == txClientName {
				return true
			}
		}
	}

	return false
}

// assignedValue returns the right-hand side a local variable is first given in fn.
func assignedValue(fn *ast.FuncDecl, name string) ast.Expr {
	for _, assign := range nodesOf[*ast.AssignStmt](fn.Body) {
		if value := assignedIn(assign.Lhs, assign.Rhs, name); value != nil {
			return value
		}
	}

	for _, spec := range nodesOf[*ast.ValueSpec](fn.Body) {
		if value := valueIn(spec, name); value != nil {
			return value
		}
	}

	return nil
}

// assignedIn returns the value paired with name in `lhs = rhs`, or nil.
func assignedIn(lhs, rhs []ast.Expr, name string) ast.Expr {
	if len(lhs) != len(rhs) {
		return nil
	}

	for index, target := range lhs {
		if ident, isIdent := target.(*ast.Ident); isIdent && ident.Name == name {
			return rhs[index]
		}
	}

	return nil
}

// valueIn returns the initialiser of name in `var name = value`, or nil.
func valueIn(spec *ast.ValueSpec, name string) ast.Expr {
	for index, ident := range spec.Names {
		if ident.Name == name && index < len(spec.Values) {
			return spec.Values[index]
		}
	}

	return nil
}
