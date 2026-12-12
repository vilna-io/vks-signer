package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

// TestMain arms the barrier this program checks for, so the
// checker's own package is one of the packages it passes.
func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestCheckDir(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		dir    string
		reason string
	}{
		{dir: "pass_goleak"},
		{dir: "pass_testinfra"},
		{dir: "pass_own_harness"},
		{dir: "pass_aliased"},
		{dir: "pass_external"},
		{dir: "pass_setup"},
		{dir: "fail_comment", reason: reasonNoBarrier},
		{dir: "fail_block_comment", reason: reasonNoBarrier},
		{dir: "fail_string", reason: reasonNoBarrier},
		{dir: "fail_helper", reason: reasonNoTestMain},
		{dir: "fail_helper_called", reason: reasonNoBarrier},
		{dir: "fail_no_barrier", reason: reasonNoBarrier},
		{dir: "fail_other_argument", reason: reasonNoBarrier},
		{dir: "fail_closure", reason: reasonNoBarrier},
		{dir: "fail_branch", reason: reasonNoBarrier},
		{dir: "fail_unimported", reason: reasonNoBarrier},
		{dir: "fail_signature", reason: reasonNoTestMain},
		{dir: "fail_method", reason: reasonNoTestMain},
		{dir: "fail_barrier_not_last", reason: reasonNoBarrier},
		{dir: "fail_exit_before", reason: reasonEarlyExit},
		{dir: "fail_return_before", reason: reasonEarlyExit},
		{dir: "fail_panic_before", reason: reasonEarlyExit},
		{dir: "fail_conditional_exit", reason: reasonEarlyExit},
		{dir: "fail_log_fatal_before", reason: reasonEarlyExit},
		{dir: "fail_closure_exit", reason: reasonEarlyExit},
		{dir: "fail_aliased_exit", reason: reasonEarlyExit},
		{dir: "fail_aliased_exit_without_m", reason: reasonEarlyExit},
		{dir: "fail_run_before", reason: reasonEarlyExit},
		{dir: "fail_ignore_option", reason: reasonIgnores},
		{dir: "fail_log_panic_dead_branch", reason: reasonEarlyExit},
	} {
		t.Run(tc.dir, func(t *testing.T) {
			t.Parallel()

			reason, err := checkPackage(t, "testdata", tc.dir)
			require.NoError(t, err)
			require.Equal(t, tc.reason, reason)
		})
	}
}

// checkPackage checks dir under root the way checkRoot does, from the files
// testPackages found there.
func checkPackage(t *testing.T, root, dir string) (string, error) {
	t.Helper()

	fsys := os.DirFS(filepath.Join(root, dir))

	packages, err := testPackages(fsys, buildContext(fsys))
	require.NoError(t, err)
	require.Len(t, packages, 1)

	return checkFiles(fsys, packages[0].files)
}

func TestCheckFiles_UnparsableFileIsAnError(t *testing.T) {
	t.Parallel()

	_, err := checkPackage(t, "testdata", "broken")
	require.ErrorContains(t, err, "parse")
}

func TestTestPackages_SkipsWhatTheGoCommandSkips(t *testing.T) {
	t.Parallel()

	fsys := os.DirFS(filepath.Join("testdata", "walk"))

	packages, err := testPackages(fsys, buildContext(fsys))
	require.NoError(t, err)
	// Not b (no test files), not d (a leading underscore hides the file from
	// the go command), and none of vendor/, testdata/, .hidden/, _under/ or
	// the nested module.
	require.Equal(t, []testPackage{
		{dir: "a", files: []string{"a/main_test.go"}},
		{dir: "c", files: []string{"c/main_test.go"}},
	}, packages)
}

func TestTestPackages_HonoursBuildConstraints(t *testing.T) {
	t.Parallel()

	fsys := os.DirFS(filepath.Join("testdata", "build_constraint"))
	ctxt := buildContext(fsys)
	ctxt.GOOS = "linux" // pinned, so the fixtures read the same on every host

	packages, err := testPackages(fsys, ctxt)
	require.NoError(t, err)
	// ignored/ holds only a //go:build ignore file, so go test builds nothing
	// there; in other_os/ and suffix/ the barrier's file is plan9-only.
	require.Equal(t, []testPackage{
		{dir: "other_os", files: []string{"other_os/case_test.go"}},
		{dir: "suffix", files: []string{"suffix/case_test.go"}},
	}, packages)

	for _, pkg := range packages {
		reason, err := checkFiles(fsys, pkg.files)
		require.NoError(t, err)
		require.Equal(t, reasonNoTestMain, reason, pkg.dir)
	}
}

func TestRun(t *testing.T) {
	t.Parallel()

	t.Run("a package without the barrier fails the run and is named", func(t *testing.T) {
		t.Parallel()

		var stdout, stderr bytes.Buffer

		code := run([]string{filepath.Join("testdata", "walk")}, &stdout, &stderr)
		require.Equal(t, exitMissing, code)
		require.Equal(t, "missing goleak barrier: testdata/walk/c: "+reasonNoBarrier+"\n", stdout.String())
		require.Empty(t, stderr.String())
	})

	t.Run("every package with the barrier passes silently", func(t *testing.T) {
		t.Parallel()

		var stdout, stderr bytes.Buffer

		code := run([]string{filepath.Join("testdata", "walk", "a")}, &stdout, &stderr)
		require.Equal(t, exitOK, code)
		require.Empty(t, stdout.String())
		require.Empty(t, stderr.String())
	})

	t.Run("an unreadable root is an error, not a pass", func(t *testing.T) {
		t.Parallel()

		var stdout, stderr bytes.Buffer

		code := run([]string{filepath.Join("testdata", "absent")}, &stdout, &stderr)
		require.Equal(t, exitError, code)
		require.Contains(t, stderr.String(), "absent")
	})

	t.Run("an unparsable test file is an error, not a pass", func(t *testing.T) {
		t.Parallel()

		var stdout, stderr bytes.Buffer

		code := run([]string{filepath.Join("testdata", "broken")}, &stdout, &stderr)
		require.Equal(t, exitError, code)
		require.Contains(t, stderr.String(), "parse")
	})
}
