package main_test

import (
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

// TestMain arms the goroutine-leak barrier every test package carries.
func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

// The exit funnel and the --version fast path live in main and end the process,
// so the only way to pin them is a process: --version is answered before any
// configuration is read, with the build line on stdout and exit code 0.
func TestVersionFlagPrintsBuildInfoWithoutConfiguration(t *testing.T) {
	t.Parallel()

	binary := filepath.Join(t.TempDir(), "signer")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", binary, ".")
	output, err := build.CombinedOutput()
	require.NoError(t, err, string(output))

	command := exec.CommandContext(t.Context(), binary, "--version")
	command.Env = []string{}

	output, err = command.CombinedOutput()
	require.NoError(t, err, string(output))
	require.Contains(t, string(output), "vks-signer version=")
}
