package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

// TestMain arms the leak barrier the sibling lint:goleak checks every package for.
func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

// fixture copies testdata/base, a module shaped like the product with every
// guarded object referenced once from its own file, into a fresh directory,
// and the files of testdata/cases/<name> over it.
func fixture(t *testing.T, name string) string {
	t.Helper()

	root := t.TempDir()
	copyTree(t, filepath.Join("testdata", "base"), root)

	if name != "" {
		copyTree(t, filepath.Join("testdata", "cases", name), root)
	}

	return root
}

func copyTree(t *testing.T, from, to string) {
	t.Helper()

	err := filepath.WalkDir(from, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}

		rel, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}

		target := filepath.Join(to, rel)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o750)
		}

		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}

		return os.WriteFile(target, data, 0o600)
	})
	require.NoError(t, err)
}

// findings runs the check on the fixture and returns its exit code and the
// module-relative file of every finding.
func findings(t *testing.T, name string) (int, []string) {
	t.Helper()

	root := fixture(t, name)

	var out, errs bytes.Buffer

	env := append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod", "GOPROXY=off", "CGO_ENABLED=0")
	code := run([]string{"-dir", root, "./..."}, &out, &errs, env)

	var files []string

	for line := range strings.SplitSeq(errs.String(), "\n") {
		finding, isFinding := strings.CutPrefix(line, "  ")
		if !isFinding {
			continue
		}

		file, _, _ := strings.Cut(finding, ":")
		rel, err := filepath.Rel(root, file)
		require.NoError(t, err)

		files = append(files, filepath.ToSlash(rel))
	}

	return code, files
}

func TestTheProductShapeHasNoFinding(t *testing.T) {
	t.Parallel()

	code, files := findings(t, "")
	require.Equal(t, exitOK, code, files)
}

func TestADecryptingCallOutsideItsFileIsAFinding(t *testing.T) {
	t.Parallel()

	code, files := findings(t, "outside_call")
	require.Equal(t, exitFindings, code)
	require.ElementsMatch(t, []string{
		"internal/app/transferservice/other.go",
		"internal/infrastructure/cbmpc/other.go",
	}, files)
}

func TestASecondCallerInTheAllowedFileIsAFinding(t *testing.T) {
	t.Parallel()

	code, files := findings(t, "second_caller")
	require.Equal(t, exitFindings, code)
	require.Equal(t, []string{"internal/app/transferservice/restore.go"}, files)
}

func TestAMethodValueIsAReference(t *testing.T) {
	t.Parallel()

	code, files := findings(t, "method_value")
	require.Equal(t, exitFindings, code)
	require.Equal(t, []string{"internal/app/transferservice/other.go"}, files)
}

func TestAnAliasedImportIsStillFound(t *testing.T) {
	t.Parallel()

	code, files := findings(t, "aliased_import")
	require.Equal(t, exitFindings, code)
	require.Equal(t, []string{"internal/infrastructure/cbmpc/other.go"}, files)
}

func TestTestFilesAreNotRead(t *testing.T) {
	t.Parallel()

	code, files := findings(t, "test_file")
	require.Equal(t, exitOK, code, files)
}

// The table names three binding functions; any other whose name marks a
// decryption or an assembly is guarded by name, and a detachment is not.
func TestAnyDecryptingFunctionOfTheBindingIsGuarded(t *testing.T) {
	t.Parallel()

	code, files := findings(t, "binding_variants")
	require.Equal(t, exitFindings, code)
	require.Equal(t, []string{
		"internal/infrastructure/cbmpc/hsm.go",
		"internal/infrastructure/cbmpc/hsm.go",
	}, files)
}

func TestAPortOfAnotherPackageIsAFinding(t *testing.T) {
	t.Parallel()

	code, files := findings(t, "foreign_port")
	require.Equal(t, exitFindings, code)
	require.Equal(t, []string{"internal/app/other/port.go", "internal/app/other/port.go"}, files,
		"the implicit and the explicit conversion")

	code, files = findings(t, "foreign_port_in_provider")
	require.Equal(t, exitOK, code, files)
}

func TestAnEmbeddingWrapperIsAFinding(t *testing.T) {
	t.Parallel()

	code, files := findings(t, "embedding_wrapper")
	require.Equal(t, exitFindings, code)
	require.Equal(t, []string{"internal/app/other/wrap.go"}, files)
}

func TestAPortConvertedToAnotherInterfaceIsAFinding(t *testing.T) {
	t.Parallel()

	code, files := findings(t, "port_converted")
	require.Equal(t, exitFindings, code)
	require.Equal(t, []string{
		"internal/app/transferservice/leak.go",
		"internal/app/transferservice/leak.go",
	}, files, "the port itself and a struct embedding it")
}

func TestATypeArgumentIsAConversion(t *testing.T) {
	t.Parallel()

	code, files := findings(t, "type_argument")
	require.Equal(t, exitFindings, code)
	require.Equal(t, []string{"internal/app/other/generic.go"}, files)
}

// The test-world package may convert; a package whose path merely starts
// like it, and its parent, may not; and the reference rule holds in it too.
func TestOnlyTheTestWorldPackageIsExempt(t *testing.T) {
	t.Parallel()

	code, files := findings(t, "test_world")
	require.Equal(t, exitFindings, code)
	require.ElementsMatch(t, []string{
		"internal/testutil/leak.go",
		"internal/testutil/transfertestx/leak.go",
		"internal/testutil/transfertest/call.go",
	}, files)
}

func TestABrokenPackageIsAnError(t *testing.T) {
	t.Parallel()

	code, _ := findings(t, "broken")
	require.Equal(t, exitError, code)
}
