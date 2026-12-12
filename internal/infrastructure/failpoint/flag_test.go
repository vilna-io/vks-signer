//nolint:testpackage // failStage is the unexported parser the flag goes through; the exported Fail reads the process's own arguments
package failpoint

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFailStageReadsTheFailAtFlag(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"equals form", []string{"--fail-at=cleanup"}, "cleanup"},
		{"separate value", []string{"--version", "--fail-at", "cleanup"}, "cleanup"},
		{"absent", []string{"--version"}, ""},
		{"flag without a value", []string{"--fail-at"}, ""},
		{"another flag is not this one", []string{"--crash-at=cleanup"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tc.want, failStage(tc.args))
		})
	}
}
