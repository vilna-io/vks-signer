package pgtest

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// Do not invent a database endpoint when none was configured.
// Environment mutation requires serial tests.
func TestResolveAdminDSN(t *testing.T) {
	cases := []struct {
		name    string
		value   string
		set     bool
		wantDSN string
		wantOK  bool
	}{
		{
			name:    "set to a real DSN",
			value:   "postgres://app:app@127.0.0.1:5432/postgres?sslmode=disable",
			set:     true,
			wantDSN: "postgres://app:app@127.0.0.1:5432/postgres?sslmode=disable",
			wantOK:  true,
		},
		{
			name:   "unset",
			set:    false,
			wantOK: false,
		},
		{
			name:   "set to the empty string",
			value:  "",
			set:    true,
			wantOK: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.set {
				t.Setenv("VKS_TEST_POSTGRES_ADMIN_URL", tc.value)
			} else {
				// t.Setenv already snapshots the ORIGINAL value (present or
				// not) and restores exactly that via t.Cleanup -- including
				// unsetting again when it was absent to begin with (see its
				// own doc and testing.go's (*common).Setenv). Setting a
				// sentinel first and then unsetting gets the same "absent
				// for this case, restored after" behaviour in two calls,
				// with no manual save/restore and no suppression.
				t.Setenv("VKS_TEST_POSTGRES_ADMIN_URL", "sentinel")
				require.NoError(t, os.Unsetenv("VKS_TEST_POSTGRES_ADMIN_URL"))
			}

			dsn, ok := resolveAdminDSN()
			require.Equal(t, tc.wantOK, ok)
			require.Equal(t, tc.wantDSN, dsn)
		})
	}
}

// Distinguish required infrastructure from an explicitly optional test run.
func TestDecideAdminDSN(t *testing.T) {
	cases := []struct {
		name        string
		dsn         string
		dsnSet      bool
		require     bool
		wantDSN     string
		wantOutcome adminDSNOutcome
	}{
		{
			name:        "DSN set -- used regardless of VKS_TEST_REQUIRE_POSTGRES",
			dsn:         "postgres://app:app@127.0.0.1:5432/postgres?sslmode=disable",
			dsnSet:      true,
			require:     true,
			wantDSN:     "postgres://app:app@127.0.0.1:5432/postgres?sslmode=disable",
			wantOutcome: adminDSNUse,
		},
		{
			name:        "DSN unset, VKS_TEST_REQUIRE_POSTGRES unset -- skip",
			dsnSet:      false,
			require:     false,
			wantOutcome: adminDSNSkip,
		},
		{
			name:        "DSN unset, VKS_TEST_REQUIRE_POSTGRES set -- fail",
			dsnSet:      false,
			require:     true,
			wantOutcome: adminDSNFail,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.dsnSet {
				t.Setenv("VKS_TEST_POSTGRES_ADMIN_URL", tc.dsn)
			} else {
				t.Setenv("VKS_TEST_POSTGRES_ADMIN_URL", "sentinel")
				require.NoError(t, os.Unsetenv("VKS_TEST_POSTGRES_ADMIN_URL"))
			}

			if tc.require {
				t.Setenv("VKS_TEST_REQUIRE_POSTGRES", "1")
			} else {
				t.Setenv("VKS_TEST_REQUIRE_POSTGRES", "sentinel")
				require.NoError(t, os.Unsetenv("VKS_TEST_REQUIRE_POSTGRES"))
			}

			dsn, outcome := decideAdminDSN()
			require.Equal(t, tc.wantOutcome, outcome)
			require.Equal(t, tc.wantDSN, dsn)
		})
	}
}
