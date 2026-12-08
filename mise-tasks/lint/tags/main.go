// Command tags is the program behind `mise run lint:tags`: a domain or view struct
// carries no serialization tag of any kind.
//
// A tag is a wire or storage contract. The moment one appears on a struct of
// internal/domain or internal/view, some code path is serializing it directly and the
// boundary conversion is being skipped. The program parses every Go file under the two
// trees, tests included, and reports every struct field that has a tag, whatever its
// key (`json:`, `yaml:`, `db:`, a custom one, or none that a library knows): the
// grep it replaces named six keys, so a seventh slipped through. Generated files are
// not read, nor is a testdata directory.
//
// The converse accident, an untagged exported field that someone marshals anyway and so
// serializes under its Go name, is `lint:view` check C.
//
// It reads syntax only, so it runs on a tree that does not compile. A directory the
// module does not have is skipped; a module with neither passes.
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
	"slices"
	"strconv"
	"strings"
)

const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2

	generatedPrefix = "// Code generated "
	generatedSuffix = " DO NOT EDIT."
)

// checkedDirs are the module-relative trees whose structs carry no tag.
func checkedDirs() []string { return []string{"internal/domain", "internal/view"} }

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run checks the module rooted at the directory named by the one optional argument
// (the current one when none) and returns the exit code: 0 when no struct is tagged,
// 1 when one is, 2 when a file could not be read or parsed.
func run(args []string, stdout, stderr io.Writer) int {
	root := "."
	if len(args) > 0 {
		root = args[0]
	}

	var (
		findings []string
		seen     bool
	)

	for _, dir := range checkedDirs() {
		tree := filepath.Join(root, filepath.FromSlash(dir))

		//nolint:gosec // tree is built from an argument of a build-time tool run by the developer, not request data
		info, err := os.Stat(tree)
		if err != nil || !info.IsDir() {
			continue
		}

		seen = true

		found, err := scan(tree)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err)

			return exitError
		}

		findings = append(findings, found...)
	}

	if !seen {
		_, _ = fmt.Fprintln(stdout, "tags OK: no internal/domain or internal/view — nothing to check")

		return exitOK
	}

	if len(findings) == 0 {
		_, _ = fmt.Fprintln(stdout, "tags OK: no struct tag in domain or view")

		return exitOK
	}

	slices.Sort(findings)
	_, _ = fmt.Fprintln(stderr, "serialization tags are banned in domain/ and view/:")

	for _, finding := range findings {
		_, _ = fmt.Fprintln(stderr, "  "+finding)
	}

	return exitFindings
}

// scan returns one finding per tagged struct field under tree.
func scan(tree string) ([]string, error) {
	var findings []string

	//nolint:gosec // tree is built from an argument of a build-time tool run by the developer, not request data
	err := filepath.WalkDir(tree, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}

		if entry.IsDir() {
			if entry.Name() == "testdata" {
				return filepath.SkipDir
			}

			return nil
		}

		if !strings.HasSuffix(path, ".go") {
			return nil
		}

		found, err := scanFile(path)
		findings = append(findings, found...)

		return err
	})
	if err != nil {
		return nil, err //nolint:wrapcheck // the walk error names the path
	}

	return findings, nil
}

func scanFile(path string) ([]string, error) {
	fset := token.NewFileSet()

	file, err := parser.ParseFile(fset, path, nil, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return nil, err //nolint:wrapcheck // the parser error names the file
	}

	if isGenerated(file) {
		return nil, nil
	}

	var findings []string

	ast.Inspect(file, func(node ast.Node) bool {
		structure, ok := node.(*ast.StructType)
		if !ok {
			return true
		}

		for _, field := range structure.Fields.List {
			if field.Tag != nil {
				line := fset.Position(field.Tag.Pos()).Line
				findings = append(findings, path+":"+strconv.Itoa(line)+": "+field.Tag.Value)
			}
		}

		return true
	})

	return findings, nil
}

// isGenerated reports whether file carries the standard generated-code header.
func isGenerated(file *ast.File) bool {
	for _, group := range file.Comments {
		if group.Pos() > file.Package {
			break
		}

		for _, comment := range group.List {
			if strings.HasPrefix(comment.Text, generatedPrefix) && strings.HasSuffix(comment.Text, generatedSuffix) {
				return true
			}
		}
	}

	return false
}
