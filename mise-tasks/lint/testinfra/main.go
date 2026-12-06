// Command testinfra is the program behind `mise run lint:testinfra`: a test and
// the fixtures it shares take no address, and no other setting, from the
// environment.
//
// An infrastructure-backed test takes its address from the provider its package
// declares. The environment is not a second channel: the same variable names
// hold the development stand's addresses, so a read from it silently points a
// test at the developer's database. The check reads syntax, not text. In every
// _test.go file and every file under internal/testutil it reports a call to
// os.Getenv or os.LookupEnv, and to Parse or ParseAs of github.com/caarlos0/env/v11,
// however the package is imported and aliased. A comment or a string that names
// one does not count, and neither does t.Setenv, which writes. Parsing the
// production configuration is the subject of the internal/config tests, so that
// tree is not read. testdata/ and vendor/ are skipped as `go list` skips them.
//
// A read that is not an infrastructure address — an opt-in switch for a live-provider
// test, say — is accepted when a comment on the same line says why:
// `// testinfra:allow <reason>`. The reason is required; a bare marker is still a
// finding. The marker accepts any variable name, so keeping it off the addresses a
// package's own provider owns is a review matter.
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
	"strconv"
	"strings"
)

const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2

	envPackage = "github.com/caarlos0/env/v11"
	configTree = "internal/config"
	fixtureDir = "internal/testutil"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run checks every root (the module's internal tree when none is given) and
// returns the exit code: 0 when no fixture reads the environment, 1 when one
// does, 2 when a file could not be read or parsed.
func run(args []string, _ io.Writer, stderr io.Writer) int {
	roots := args
	if len(roots) == 0 {
		roots = []string{"internal"}
	}

	code := exitOK

	for _, root := range roots {
		positions, err := checkTree(root)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err)

			return exitError
		}

		for _, position := range positions {
			_, _ = fmt.Fprintf(stderr, "%s: a test fixture reads the environment; "+
				"take the address from the package's provider value, or say why with `// testinfra:allow <reason>`\n", position)
			code = exitFindings
		}
	}

	return code
}

// walker collects the findings of one tree.
type walker struct {
	positions []token.Position
}

func checkTree(root string) ([]token.Position, error) {
	var w walker

	//nolint:gosec // root is an argument of a build-time tool run by the developer, not request data
	err := filepath.WalkDir(root, w.visit)

	return w.positions, err //nolint:wrapcheck // the standard library error names the path
}

func (w *walker) visit(path string, entry fs.DirEntry, walkErr error) error {
	if walkErr != nil {
		return walkErr
	}

	slashed := filepath.ToSlash(path)
	if entry.IsDir() {
		if skipDir(entry.Name()) || strings.HasSuffix("/"+slashed, "/"+configTree) {
			return filepath.SkipDir
		}

		return nil
	}

	if !isFixture(slashed) {
		return nil
	}

	found, err := checkFile(path)
	w.positions = append(w.positions, found...)

	return err
}

// skipDir reports the directories `go list ./...` never enters.
func skipDir(name string) bool {
	return name == "testdata" || name == "vendor" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")
}

func isFixture(path string) bool {
	if !strings.HasSuffix(path, ".go") {
		return false
	}

	return strings.HasSuffix(path, "_test.go") || strings.Contains("/"+path, "/"+fixtureDir+"/")
}

// checkFile returns the position of every environment read in one file.
func checkFile(path string) ([]token.Position, error) {
	files := token.NewFileSet()

	file, err := parser.ParseFile(files, path, nil, parser.SkipObjectResolution|parser.ParseComments)
	if err != nil {
		return nil, err //nolint:wrapcheck // the parser error names the file
	}

	imports, err := importNames(file)
	if err != nil {
		return nil, err
	}

	var positions []token.Position

	allowed := allowedLines(files, file)

	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if ok && isAmbientCall(call.Fun, imports) && !allowed[files.Position(call.End()).Line] {
			positions = append(positions, files.Position(call.Pos()))
		}

		return true
	})

	return positions, nil
}

// allowMarker opens a comment that accepts an environment read on its line.
const allowMarker = "testinfra:allow"

// allowedLines returns the lines that carry `// testinfra:allow <reason>` with a
// non-empty reason.
func allowedLines(files *token.FileSet, file *ast.File) map[int]bool {
	lines := map[int]bool{}

	for _, group := range file.Comments {
		for _, comment := range group.List {
			text, found := strings.CutPrefix(comment.Text, "//")
			if !found {
				continue
			}

			reason, found := strings.CutPrefix(strings.TrimSpace(text), allowMarker)
			if found && strings.TrimSpace(reason) != "" {
				lines[files.Position(comment.Pos()).Line] = true
			}
		}
	}

	return lines
}

// importNames maps the name each import is bound to in the file to its path.
func importNames(file *ast.File) (map[string]string, error) {
	imports := make(map[string]string, len(file.Imports))

	for _, imp := range file.Imports {
		value, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			return nil, err //nolint:wrapcheck // the error quotes the import path
		}

		name := filepath.Base(value)
		if value == envPackage {
			name = "env" // the path ends in its major version; the package is named env
		}

		if imp.Name != nil {
			name = imp.Name.Name
		}

		imports[name] = value
	}

	return imports, nil
}

func isAmbientCall(expression ast.Expr, imports map[string]string) bool {
	function := expression
	if generic, ok := expression.(*ast.IndexExpr); ok {
		function = generic.X // env.ParseAs[T]
	}

	selector, ok := function.(*ast.SelectorExpr)
	if !ok {
		return false
	}

	owner, ok := selector.X.(*ast.Ident)
	if !ok {
		return false
	}

	switch imports[owner.Name] {
	case "os":
		return selector.Sel.Name == "Getenv" || selector.Sel.Name == "LookupEnv"
	case envPackage:
		return selector.Sel.Name == "Parse" || selector.Sel.Name == "ParseAs"
	default:
		return false
	}
}
