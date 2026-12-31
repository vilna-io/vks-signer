package cbmpc_test

import (
	"bufio"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
)

// TestBuildDescriptionNamesThePinnedNativeInputs keeps the build information a
// signer reports in step with the native inputs the build actually pins.
func TestBuildDescriptionNamesThePinnedNativeInputs(t *testing.T) {
	t.Parallel()

	pins := readVersionsEnv(t, "../../../build/versions.env")
	require.NotEmpty(t, pins["CBMPC_TAG"])
	require.NotEmpty(t, pins["CBMPC_GO_TAG"])
	pinned := "cb-mpc/" + pins["CBMPC_TAG"] + "+cb-mpc-go/" + pins["CBMPC_GO_TAG"]
	require.Equal(t, cbmpc.BuildDescription, pinned)
}

func readVersionsEnv(t *testing.T, path string) map[string]string {
	t.Helper()

	file, err := os.Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, file.Close()) })

	pins := map[string]string{}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		require.True(t, ok, "line without a value: %q", line)
		pins[name] = value
	}
	require.NoError(t, scanner.Err())

	return pins
}
