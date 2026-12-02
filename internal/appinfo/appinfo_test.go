package appinfo_test

import (
	"io"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"

	"github.com/vilna-io/vks-signer/internal/appinfo"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

//nolint:paralleltest // mutates process-global os.Args.
func TestVersionRequestedRecognizesOnlyVersionFlags(t *testing.T) {
	original := os.Args
	t.Cleanup(func() { os.Args = original })

	cases := []struct {
		name string
		args []string
		want bool
	}{
		{name: "long flag", args: []string{"api", "--version"}, want: true},
		{name: "short flag", args: []string{"api", "-version"}, want: true},
		{name: "ordinary startup", args: []string{"api"}, want: false},
		{name: "similar flag", args: []string{"api", "--versions"}, want: false},
	}

	//nolint:paralleltest // every subtest mutates the same process-global os.Args.
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			os.Args = tc.args

			require.Equal(t, tc.want, appinfo.VersionRequested())
		})
	}
}

//nolint:paralleltest // replaces process-global os.Stdout.
func TestPrintVersionWritesBuildIdentityToStdout(t *testing.T) {
	read, write, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, read.Close()) })

	original := os.Stdout
	os.Stdout = write
	t.Cleanup(func() { os.Stdout = original })

	appinfo.PrintVersion()
	require.NoError(t, write.Close())

	got, err := io.ReadAll(read)
	require.NoError(t, err)
	require.Equal(t, "vks-signer version=dev commit=none build_time=unknown\n", string(got))
}
