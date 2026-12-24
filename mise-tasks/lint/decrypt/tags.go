package main

import (
	"bufio"
	"go/build/constraint"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/gokern/werr/v2"
)

// implicitTags are the tags the go command sets on its own: the operating
// systems and architectures, the compiler and cgo, and the release tags. A
// file behind one of them builds for another platform, which a pass on this
// one cannot load.
//
//nolint:gochecknoglobals // a fixed lookup table, not mutable state
var implicitTags = []string{
	"aix", "android", "darwin", "dragonfly", "freebsd", "hurd", "illumos", "ios", "js", "linux", "nacl",
	"netbsd", "openbsd", "plan9", "solaris", "wasip1", "windows", "zos",
	"386", "amd64", "amd64p32", "arm", "armbe", "arm64", "arm64be", "loong64", "mips", "mipsle", "mips64",
	"mips64le", "mips64p32", "mips64p32le", "ppc", "ppc64", "ppc64le", "riscv", "riscv64", "s390", "s390x",
	"sparc", "sparc64", "wasm",
	"cgo", "gc", "gccgo", "unix", "ignore",
}

// buildTags returns the build tags the module's own production files under
// root name, other than the implicit ones, sorted. Vendored code, test data,
// hidden directories and nested modules are not read.
func buildTags(root string) ([]string, error) {
	found := map[string]bool{}

	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}

		return visitForTags(root, path, entry, found)
	})
	if err != nil {
		return nil, werr.Wrap(err)
	}

	tags := make([]string, 0, len(found))

	for tag := range found {
		if !slices.Contains(implicitTags, tag) && !strings.HasPrefix(tag, "go1.") {
			tags = append(tags, tag)
		}
	}

	slices.Sort(tags)

	return tags, nil
}

// visitForTags adds the tags of one production file to found and skips the
// directories outside the module's own code.
func visitForTags(root, path string, entry fs.DirEntry, found map[string]bool) error {
	name := entry.Name()

	if entry.IsDir() {
		if path != root && skipped(path, name) {
			return filepath.SkipDir
		}

		return nil
	}

	if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") ||
		strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
		return nil
	}

	return tagsOf(path, found)
}

// skipped reports whether a directory is outside the module's own code.
func skipped(path, name string) bool {
	if name == "vendor" || name == "testdata" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
		return true
	}

	_, err := os.Stat(filepath.Join(path, "go.mod"))

	return err == nil
}

// tagsOf adds the tags of the file's build constraints to found: its
// //go:build line and any legacy // +build lines, which the go tool honours
// in a file that has no //go:build line.
func tagsOf(path string, found map[string]bool) error {
	file, err := os.Open(path) //nolint:gosec // a file of the module the walk found
	if err != nil {
		return werr.Wrap(err)
	}
	defer file.Close()

	lines := bufio.NewScanner(file)
	for lines.Scan() {
		line := strings.TrimSpace(lines.Text())
		if strings.HasPrefix(line, "package ") {
			break
		}

		if !constraint.IsGoBuild(line) && !constraint.IsPlusBuild(line) {
			continue
		}

		expr, parseErr := constraint.Parse(line)
		if parseErr != nil {
			return werr.Wrap(parseErr)
		}

		collect(expr, found)
	}

	return werr.Wrap(lines.Err())
}

// collect adds every tag of expr to found.
func collect(expr constraint.Expr, found map[string]bool) {
	switch node := expr.(type) {
	case *constraint.TagExpr:
		found[node.Tag] = true
	case *constraint.NotExpr:
		collect(node.X, found)
	case *constraint.AndExpr:
		collect(node.X, found)
		collect(node.Y, found)
	case *constraint.OrExpr:
		collect(node.X, found)
		collect(node.Y, found)
	default:
	}
}
