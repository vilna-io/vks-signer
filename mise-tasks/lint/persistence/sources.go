package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/gokern/werr/v2"
)

const (
	pgxpoolPath  = "github.com/jackc/pgx/v5/pgxpool"
	pgtypePath   = "github.com/jackc/pgx/v5/pgtype"
	uuidPath     = "github.com/google/uuid"
	trmpgxPath   = "github.com/avito-tech/go-transaction-manager/drivers/pgxv5/v2"
	trmctxPath   = "github.com/avito-tech/go-transaction-manager/trm/v2/context"
	generatedTag = "Code generated"
	generatedEnd = "DO NOT EDIT"
)

// sourceFile is one production Go file of a scanned tree.
type sourceFile struct {
	// rel is the slash path from the repository root; dir its directory.
	rel, dir string
	// root is the scanned tree's own root, as a slash path from the repository root.
	root    string
	fset    *token.FileSet
	syntax  *ast.File
	imports map[string]string
}

// versionSuffix matches the `/v2` major-version element of an import path.
var versionSuffix = regexp.MustCompile(`^v[0-9]+$`)

// loadTree parses every production file under repository-relative tree. Test files,
// generated files and testdata are not read; a tree that does not exist is empty.
func loadTree(repo, tree string) ([]*sourceFile, error) {
	base := filepath.Join(repo, filepath.FromSlash(tree))

	info, err := os.Stat(base)
	if err != nil || !info.IsDir() {
		return nil, nil //nolint:nilerr // a repository without the tree has nothing to check there
	}

	walker := &treeWalker{repo: repo, tree: tree, files: nil}

	err = filepath.WalkDir(base, walker.visit)
	if err != nil {
		return nil, werr.Wrapf(errUnreadable, "walk %s: %v", tree, err)
	}

	return walker.files, nil
}

// treeWalker collects the parsed production files of one tree.
type treeWalker struct {
	repo, tree string
	files      []*sourceFile
}

// visit is the WalkDir callback: it parses a production Go file and skips the rest.
func (w *treeWalker) visit(file string, entry fs.DirEntry, walkErr error) error {
	if walkErr != nil {
		return werr.Wrapf(walkErr, "scan %s", file)
	}

	if entry.IsDir() {
		if entry.Name() == "testdata" {
			return filepath.SkipDir
		}

		return nil
	}

	if !strings.HasSuffix(file, ".go") || strings.HasSuffix(file, "_test.go") {
		return nil
	}

	parsed, err := parseFile(w.repo, w.tree, file)
	if err != nil {
		return err
	}

	if parsed != nil {
		w.files = append(w.files, parsed)
	}

	return nil
}

// parseFile parses one file, or returns nil for generated code.
func parseFile(repo, tree, file string) (*sourceFile, error) {
	fset := token.NewFileSet()

	syntax, err := parser.ParseFile(fset, file, nil, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return nil, werr.Wrapf(err, "parse %s", file)
	}

	if isGenerated(syntax) {
		return nil, nil //nolint:nilnil // generated code is not read; the caller skips it
	}

	relative, err := filepath.Rel(repo, file)
	if err != nil {
		return nil, werr.Wrapf(err, "relative %s", file)
	}

	relative = filepath.ToSlash(relative)

	return &sourceFile{
		rel:     relative,
		dir:     path.Dir(relative),
		root:    tree,
		fset:    fset,
		syntax:  syntax,
		imports: importNames(syntax),
	}, nil
}

// isGenerated reports whether the file carries the standard generated-code header.
func isGenerated(file *ast.File) bool {
	for _, group := range file.Comments {
		if group.Pos() > file.Package {
			return false
		}

		for _, comment := range group.List {
			if strings.Contains(comment.Text, generatedTag) && strings.Contains(comment.Text, generatedEnd) {
				return true
			}
		}
	}

	return false
}

// importNames maps the name each import is written under in the file to its path.
func importNames(file *ast.File) map[string]string {
	names := make(map[string]string, len(file.Imports))

	for _, spec := range file.Imports {
		importPath := strings.Trim(spec.Path.Value, "\"`")

		name := defaultImportName(importPath)
		if spec.Name != nil {
			name = spec.Name.Name
		}

		names[name] = importPath
	}

	return names
}

// defaultImportName is the name a package is most likely declared under: the last
// element of its path, below a major-version element.
func defaultImportName(importPath string) string {
	elements := strings.Split(importPath, "/")

	last := elements[len(elements)-1]
	if len(elements) > 1 && versionSuffix.MatchString(last) {
		last = elements[len(elements)-2]
	}

	return strings.NewReplacer("-", "_", ".", "_").Replace(last)
}

// position renders a node as path:line.
func (f *sourceFile) position(node ast.Node) string {
	return f.rel + ":" + strconv.Itoa(f.fset.Position(node.Pos()).Line)
}

// selects reports whether expr is `<package>.<name>` of the import path (any name
// when name is empty).
func (f *sourceFile) selects(expr ast.Expr, importPath, name string) bool {
	selector, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}

	ident, ok := selector.X.(*ast.Ident)
	if !ok || f.imports[ident.Name] != importPath {
		return false
	}

	return name == "" || selector.Sel.Name == name
}

// selectsSuffix is selects for an import path known by its last elements, such as
// `/errorz` or `/pg/tenancy`, which a module renames per service.
func (f *sourceFile) selectsSuffix(expr ast.Expr, suffix string) (string, bool) {
	selector, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return "", false
	}

	ident, ok := selector.X.(*ast.Ident)
	if !ok {
		return "", false
	}

	importPath, known := f.imports[ident.Name]
	if !known || !pathEndsWith(importPath, suffix) {
		return "", false
	}

	return selector.Sel.Name, true
}

// pathEndsWith reports whether an import path is the suffix or ends in "/suffix".
func pathEndsWith(importPath, suffix string) bool {
	return importPath == suffix || strings.HasSuffix(importPath, "/"+suffix)
}

// inRoot reports whether the file sits directly in the tree's root directory: the
// root package of the adapter, where repositories live.
func (f *sourceFile) inRoot() bool {
	return f.dir == f.root
}

// below reports whether any directory element of the file's path below the tree root
// is one of names.
func (f *sourceFile) below(names ...string) bool {
	rest := strings.TrimPrefix(f.dir, f.root)

	for element := range strings.SplitSeq(rest, "/") {
		if slices.Contains(names, element) {
			return true
		}
	}

	return false
}

// recvTypeName returns the receiver type name of a method, without a pointer.
func recvTypeName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return ""
	}

	expr := fn.Recv.List[0].Type
	for {
		switch typed := expr.(type) {
		case *ast.StarExpr:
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

// docLines returns a declaration's doc comment, one comment line per element with the
// slashes removed.
func docLines(group *ast.CommentGroup) []string {
	if group == nil {
		return nil
	}

	lines := make([]string, 0, len(group.List))

	for _, comment := range group.List {
		lines = append(lines, strings.TrimSpace(strings.TrimPrefix(comment.Text, "//")))
	}

	return lines
}

// typeDocs maps every type declared in the file to its doc comment lines.
func typeDocs(file *ast.File) map[string][]string {
	docs := make(map[string][]string)

	for _, decl := range file.Decls {
		gen, isGen := decl.(*ast.GenDecl)
		if !isGen {
			continue
		}

		for _, spec := range gen.Specs {
			if typed, isType := spec.(*ast.TypeSpec); isType {
				docs[typed.Name.Name] = docLines(declarationDoc(typed, gen))
			}
		}
	}

	return docs
}

// declarationDoc is the comment of a type spec, or of the declaration that groups it.
func declarationDoc(spec *ast.TypeSpec, gen *ast.GenDecl) *ast.CommentGroup {
	if spec.Doc != nil {
		return spec.Doc
	}

	return gen.Doc
}

// nodesOf lists every node of type T under root.
func nodesOf[T ast.Node](root ast.Node) []T {
	var found []T

	ast.Inspect(root, func(node ast.Node) bool {
		if typed, ok := node.(T); ok {
			found = append(found, typed)
		}

		return true
	})

	return found
}

// hasMarker reports whether a doc comment carries `<marker> <reason>` with a reason.
func hasMarker(lines []string, marker string) bool {
	for _, line := range lines {
		rest, found := strings.CutPrefix(line, marker)
		if found && strings.TrimSpace(rest) != "" {
			return true
		}
	}

	return false
}
