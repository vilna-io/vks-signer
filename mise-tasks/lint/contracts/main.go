// Command contracts is the program behind `mise run lint:contracts`: the
// service's wire vocabulary is a leaf, and nothing outside it spells a subject
// out.
//
// internal/contracts holds the typed Topic, Consumer and RequestTopic values, the
// builders for dynamic qualifiers and the root constants — strings and pure
// helpers, nothing that touches a broker. Two properties keep that true, and
// arch-lint cannot express either, because commonComponents are importable by
// every component and a literal is not an import.
//
// Check A, purity: a production file of internal/contracts imports nothing of
// this module and nothing of nats-io. Tests are not read: the golden
// wire tests import the package under test itself.
//
// Check B, one spelling: in a production, hand-written file anywhere else in the
// module (internal/, cmd/ and pkg/), no string literal repeats the vocabulary. A
// literal does when it equals the value of a constant of internal/contracts, when it
// starts with such a value and a dot (`billing.invoice.created.eu`), or when it
// starts with `<root>.<noun>` for a root — a constant named Root followed by a
// capital, such as RootProvider = "provider" — and a noun the vocabulary declares
// under that root (the token after the root in any string of the package, builders
// included). A root on its own is never a finding: it is also a binary name, a
// metric label and a log key, and a stream name stays in infrastructure. Nothing is
// exempt beyond internal/contracts and internal/testutil, tests and generated
// files, whose golden strings pin the exact value on purpose. A finding is fixed by
// importing the constant, or by naming the string in the contracts when it belongs
// there.
//
// The residual class is a literal that shares a root and a declared noun without being
// a subject: a public error code or an advisory-lock key spelled `<root>.<noun>...`.
// It is rare because the noun must be one the vocabulary itself uses; when it
// happens, the string moves into the vocabulary's owner package or is renamed, as a
// suppression would hide the next real subject.
//
// A module without internal/contracts has nothing to check and passes.
//
// Standard library only, so `go run` builds it from the build cache.
package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2

	contractsDir = "internal/contracts"
	testutilDir  = "internal/testutil"
	modulePrefix = "module"

	generatedPrefix = "// Code generated "
	generatedSuffix = " DO NOT EDIT."
)

// forbiddenImports are the import-path prefixes the vocabulary never reaches
// for, beside the module's own packages.
func forbiddenImports() []string {
	return []string{"github.com/nats-io/"}
}

// checkedScopes are the module-relative trees whose production files check B reads.
func checkedScopes() []string { return []string{"internal", "cmd", "pkg"} }

var rootName = regexp.MustCompile(`^Root[A-Z]`)

// noModuleError names a go.mod that declares no module.
type noModuleError struct{ root string }

func (e noModuleError) Error() string { return e.root + ": go.mod declares no module" }

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

// run checks the module rooted at the directory named by the one optional
// argument (the current one when none) and returns the exit code: 0 when the
// vocabulary is pure and nothing spells it out, 1 when a finding exists, 2 when a
// file could not be read or parsed.
func run(args []string, stderr io.Writer) int {
	root := "."
	if len(args) > 0 {
		root = args[0]
	}

	findings, err := check(root)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)

		return exitError
	}

	for _, finding := range findings {
		_, _ = fmt.Fprintln(stderr, finding)
	}

	if len(findings) > 0 {
		return exitFindings
	}

	return exitOK
}

// check returns every finding of the module at root, sorted, or an error when a
// file cannot be read.
func check(root string) ([]string, error) {
	contracts := filepath.Join(root, filepath.FromSlash(contractsDir))

	if !isDir(contracts) {
		return nil, nil
	}

	module, err := modulePath(root)
	if err != nil {
		return nil, err
	}

	vocab, findings, err := readVocabulary(contracts, module)
	if err != nil {
		return nil, err
	}

	spelled, err := spelledOut(root, vocab)
	if err != nil {
		return nil, err
	}

	findings = append(findings, spelled...)
	slices.Sort(findings)

	return findings, nil
}

func isDir(dir string) bool {
	//nolint:gosec // dir is built from an argument of a build-time tool run by the developer, not request data
	info, err := os.Stat(dir)

	return err == nil && info.IsDir()
}

// modulePath reads the module path from go.mod.
func modulePath(root string) (string, error) {
	//nolint:gosec // root is an argument of a build-time tool run by the developer, not request data
	content, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return "", err //nolint:wrapcheck // the error names the path
	}

	for line := range strings.SplitSeq(string(content), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == modulePrefix {
			return strings.Trim(fields[1], `"`), nil
		}
	}

	return "", noModuleError{root: root}
}

// parsedFile is one parsed source file with the set that resolves its positions.
type parsedFile struct {
	files *token.FileSet
	ast   *ast.File
}

func parse(file string) (parsedFile, error) {
	files := token.NewFileSet()

	parsed, err := parser.ParseFile(files, file, nil, parser.SkipObjectResolution|parser.ParseComments)
	if err != nil {
		return parsedFile{}, err //nolint:wrapcheck // the parser error names the file
	}

	return parsedFile{files: files, ast: parsed}, nil
}

// goFiles lists the production .go files under dir: tests are never read.
func goFiles(dir string) ([]string, error) {
	var found []string

	//nolint:gosec // dir is built from an argument of a build-time tool run by the developer, not request data
	err := filepath.WalkDir(dir, func(file string, entry fs.DirEntry, walkErr error) error {
		switch {
		case walkErr != nil:
			return walkErr
		case entry.IsDir() && skipDir(entry.Name()):
			return filepath.SkipDir
		case !entry.IsDir() && strings.HasSuffix(file, ".go") && !strings.HasSuffix(file, "_test.go"):
			found = append(found, file)

			return nil
		default:
			return nil
		}
	})

	return found, err //nolint:wrapcheck // the standard library error names the path
}

// skipDir reports the directories `go list ./...` never enters.
func skipDir(name string) bool {
	return name == "testdata" || name == "vendor" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")
}

// isGenerated reports the standard marker of a generated file, which must precede
// the package clause.
func isGenerated(file *ast.File) bool {
	for _, group := range file.Comments {
		if group.Pos() >= file.Package {
			return false
		}

		for _, comment := range group.List {
			if strings.HasPrefix(comment.Text, generatedPrefix) && strings.HasSuffix(comment.Text, generatedSuffix) {
				return true
			}
		}
	}

	return false
}

// readVocabulary is check A over the package and the collection of its constants.
func readVocabulary(contracts, module string) (*vocabulary, []string, error) {
	files, err := goFiles(contracts)
	if err != nil {
		return nil, nil, err
	}

	var findings []string

	vocab := newVocabulary()

	for _, file := range files {
		parsed, parseErr := parse(file)
		if parseErr != nil {
			return nil, nil, parseErr
		}

		findings = append(findings, purity(parsed, module)...)
		vocab.collect(parsed.ast)
	}

	vocab.declareNouns()

	return vocab, findings, nil
}

// purity is check A for one production file of internal/contracts.
func purity(file parsedFile, module string) []string {
	var findings []string

	for _, spec := range file.ast.Imports {
		imported, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}

		position := file.files.Position(spec.Pos())

		own := module + "/" + contractsDir
		isOwn := imported == own || strings.HasPrefix(imported, own+"/")

		if !isOwn && (imported == module || strings.HasPrefix(imported, module+"/")) {
			findings = append(findings, fmt.Sprintf(
				"%s: internal/contracts imports %s, a package of this module outside the vocabulary; it is a leaf",
				position, imported))
		}

		if hasAnyPrefix(imported, forbiddenImports()) {
			findings = append(findings, fmt.Sprintf(
				"%s: internal/contracts imports %s; the vocabulary is strings and pure helpers, no broker client",
				position, imported))
		}
	}

	return findings
}

func hasAnyPrefix(value string, prefixes []string) bool {
	return slices.ContainsFunc(prefixes, func(prefix string) bool { return strings.HasPrefix(value, prefix) })
}

// vocabulary is what internal/contracts declares: every non-empty string
// constant value but the roots, the roots, every string of the package (for the
// nouns builders spell), and from the last two the `<root>.<noun>` prefixes.
type vocabulary struct {
	values  map[string]string // value -> a constant that has it
	roots   map[string]string // root value -> the Root constant
	strings map[string]bool   // every non-empty string of the package
	nouns   map[string]string // "<root>.<noun>" -> the root's constant
}

func newVocabulary() *vocabulary {
	return &vocabulary{
		values:  map[string]string{},
		roots:   map[string]string{},
		strings: map[string]bool{},
		nouns:   map[string]string{},
	}
}

// collect reads the string constants of one file. A constant defined by a literal,
// a concatenation of literals or a constant of the same file is resolved; one
// built any other way has no value this check can compare and is skipped.
func (v *vocabulary) collect(file *ast.File) {
	for name, text := range resolveConstants(file) {
		switch {
		case text == "":
		case rootName.MatchString(name):
			v.roots[text] = name
		case ast.IsExported(name):
			// An unexported constant is the package's own detail (a family or
			// namespace token the builders use), not vocabulary a caller imports.
			v.values[text] = name
		default:
		}
	}

	ast.Inspect(file, func(node ast.Node) bool {
		if lit, ok := node.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			v.addString(lit.Value)
		}

		return true
	})
}

// addString records the value of one string literal of the package.
func (v *vocabulary) addString(quoted string) {
	text, err := strconv.Unquote(quoted)
	if err == nil && text != "" {
		v.strings[text] = true
	}
}

// declareNouns derives the `<root>.<noun>` prefixes once every file is read.
func (v *vocabulary) declareNouns() {
	for text := range v.strings {
		for root, name := range v.roots {
			rest, found := strings.CutPrefix(text, root+".")
			if !found {
				continue
			}

			if noun, _, _ := strings.Cut(rest, "."); noun != "" {
				v.nouns[root+"."+noun] = name
			}
		}
	}
}

// resolveConstants maps each resolvable string constant of a file to its value.
func resolveConstants(file *ast.File) map[string]string {
	known := map[string]string{}
	specs := constSpecs(file)

	// Two passes settle a constant that names one declared further down the file.
	for range 2 {
		for _, spec := range specs {
			resolveSpec(spec, known)
		}
	}

	return known
}

func resolveSpec(spec *ast.ValueSpec, known map[string]string) {
	for at, name := range spec.Names {
		if at >= len(spec.Values) {
			return
		}

		if text, ok := evaluate(spec.Values[at], known); ok {
			known[name.Name] = text
		}
	}
}

// constSpecs lists the value specs of every const declaration of a file.
func constSpecs(file *ast.File) []*ast.ValueSpec {
	var specs []*ast.ValueSpec

	for _, decl := range file.Decls {
		gen, isGen := decl.(*ast.GenDecl)
		if !isGen || gen.Tok != token.CONST {
			continue
		}

		for _, spec := range gen.Specs {
			if value, isValue := spec.(*ast.ValueSpec); isValue {
				specs = append(specs, value)
			}
		}
	}

	return specs
}

// evaluate resolves a string constant expression: a literal, a parenthesis, a
// `+` of two such expressions, or the name of a constant already resolved.
func evaluate(expr ast.Expr, known map[string]string) (string, bool) {
	switch node := expr.(type) {
	case *ast.BasicLit:
		text, err := strconv.Unquote(node.Value)

		return text, node.Kind == token.STRING && err == nil
	case *ast.ParenExpr:
		return evaluate(node.X, known)
	case *ast.Ident:
		text, ok := known[node.Name]

		return text, ok
	case *ast.BinaryExpr:
		return concatenation(node, known)
	default:
		return "", false
	}
}

func concatenation(node *ast.BinaryExpr, known map[string]string) (string, bool) {
	if node.Op != token.ADD {
		return "", false
	}

	left, leftOK := evaluate(node.X, known)
	right, rightOK := evaluate(node.Y, known)

	return left + right, leftOK && rightOK
}

// spelledOut is check B over every checked tree of the module.
func spelledOut(root string, vocab *vocabulary) ([]string, error) {
	if len(vocab.values) == 0 && len(vocab.nouns) == 0 {
		return nil, nil
	}

	var findings []string

	for _, scope := range checkedScopes() {
		found, err := scopeFindings(root, filepath.Join(root, scope), vocab)
		if err != nil {
			return nil, err
		}

		findings = append(findings, found...)
	}

	return findings, nil
}

// scopeFindings reads the production files of one tree, when the module has it.
func scopeFindings(root, dir string, vocab *vocabulary) ([]string, error) {
	if !isDir(dir) {
		return nil, nil
	}

	files, err := goFiles(dir)
	if err != nil {
		return nil, err
	}

	var findings []string

	for _, file := range files {
		if exempt(root, file) {
			continue
		}

		found, parseErr := literalsOfFile(file, vocab)
		if parseErr != nil {
			return nil, parseErr
		}

		findings = append(findings, found...)
	}

	return findings, nil
}

// literalsOfFile parses one file and reports its literals, unless it is generated.
func literalsOfFile(file string, vocab *vocabulary) ([]string, error) {
	parsed, err := parse(file)
	if err != nil || isGenerated(parsed.ast) {
		return nil, err
	}

	return literals(parsed, vocab), nil
}

// exempt reports the two trees whose files may spell the vocabulary out.
func exempt(root, file string) bool {
	relative, err := filepath.Rel(root, file)
	if err != nil {
		return false
	}

	slashed := filepath.ToSlash(relative)

	return within(slashed, contractsDir) || within(slashed, testutilDir)
}

func within(file, dir string) bool {
	return strings.HasPrefix(file, dir+"/")
}

// literals reports every string literal of one file that spells the vocabulary.
// An import path and a struct tag are string literals of the syntax tree and not
// strings the program uses, so they are not read.
func literals(file parsedFile, vocab *vocabulary) []string {
	var findings []string

	skipped := map[*ast.BasicLit]bool{}
	for _, spec := range file.ast.Imports {
		skipped[spec.Path] = true
	}

	ast.Inspect(file.ast, func(node ast.Node) bool {
		if field, ok := node.(*ast.Field); ok && field.Tag != nil {
			skipped[field.Tag] = true
		}

		if lit, ok := node.(*ast.BasicLit); ok && lit.Kind == token.STRING && !skipped[lit] {
			findings = append(findings, finding(file, lit, vocab)...)
		}

		return true
	})

	return findings
}

// finding is the report for one literal, empty when it spells nothing.
func finding(file parsedFile, lit *ast.BasicLit, vocab *vocabulary) []string {
	text, err := strconv.Unquote(lit.Value)
	if err != nil {
		return nil
	}

	reason := spellsVocabulary(text, vocab)
	if reason == "" {
		return nil
	}

	return []string{fmt.Sprintf(
		"%s: the literal %s %s; use the constant from internal/contracts",
		file.files.Position(lit.Pos()), lit.Value, reason)}
}

// spellsVocabulary says how a literal repeats the vocabulary, or "" when it does not.
func spellsVocabulary(text string, vocab *vocabulary) string {
	if name, ok := vocab.values[text]; ok {
		return "equals the value of contracts constant " + name
	}

	for value, name := range vocab.values {
		// Only a value that is itself a dotted subject is extended by a suffix.
		if strings.Contains(value, ".") && strings.HasPrefix(text, value+".") {
			return "starts with the value of contracts constant " + name
		}
	}

	for prefix, name := range vocab.nouns {
		if text == prefix || strings.HasPrefix(text, prefix+".") {
			return "starts with " + prefix + ", a subject family of contracts constant " + name
		}
	}

	return ""
}
