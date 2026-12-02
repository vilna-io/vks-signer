package errorz_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// moduleRoot is this test's distance from the directory holding go.mod.
const moduleRoot = "../.."

// notThisModule are the TOP-LEVEL directories whose Go files belong to
// somebody else: the vendored dependency tree, the native cb-mpc checkout and
// any live git worktree of this repository. The same three the architecture
// linter excludes.
//
// They are excluded by their place in the tree rather than by name. A name
// matched at any depth also excludes a package of THIS module that happens to
// be called build or vendor, and an exclusion nobody can see from the import
// it silently permits is the shape of hole this whole check exists to close.
var notThisModule = []string{"vendor", "build", ".worktrees", ".git", "node_modules"}

// TestNoErrcodesImport restricts core error classification to explicit library
// boundaries. Product failures use errorz. Scan the whole module so newly added
// packages cannot bypass the boundary check.
func TestNoErrcodesImport(t *testing.T) {
	t.Parallel()

	const boundaryMarker = "vks-core boundary"
	const errcodesImport = `"github.com/vilna-io/vks-core/errcodes"`

	root, err := filepath.Abs(moduleRoot)
	require.NoError(t, err)

	// This file is excluded by the path the COMPILER reports for it, not by a
	// name: it contains the import string literally, as the constant the walk
	// greps for, which would otherwise make the test fail against itself —
	// and a name matched anywhere would exempt any other file that came to be
	// called the same.
	_, self, _, ok := runtime.Caller(0)
	require.True(t, ok, "the walk cannot exclude this file without its own path")

	excluded := make([]string, 0, len(notThisModule))
	for _, name := range notThisModule {
		excluded = append(excluded, filepath.Join(root, name))
	}

	fset := token.NewFileSet()

	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}

		if entry.IsDir() {
			if slices.Contains(excluded, path) {
				return fs.SkipDir
			}

			return nil
		}

		if path == self || !strings.HasSuffix(entry.Name(), ".go") {
			return nil
		}

		source, readErr := os.ReadFile(path) //nolint:gosec // the path comes from this repository's own tree walk.
		require.NoError(t, readErr)

		if !strings.Contains(string(source), errcodesImport) {
			return nil
		}

		file, parseErr := parser.ParseFile(fset, path, source, parser.ParseComments)
		require.NoError(t, parseErr)

		marked := false

		for _, group := range file.Comments {
			if strings.Contains(group.Text(), boundaryMarker) {
				marked = true

				break
			}
		}

		require.True(t, marked, "%s imports vks-core/errcodes without a %q marker comment",
			path, boundaryMarker)

		return nil
	})
	require.NoError(t, err)
}
