package config_test

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/config"
)

// Environment mutation requires serial tests.

func unsetEnv(t *testing.T, key string) {
	t.Helper()

	original, wasSet := os.LookupEnv(key)
	require.NoError(t, os.Unsetenv(key))

	t.Cleanup(func() {
		if wasSet {
			//nolint:usetesting // t.Setenv cannot restore an originally absent variable.
			require.NoError(t, os.Setenv(key, original))
		}
	})
}

func TestLoadAPIEnvUsesOnlyAPIConfiguration(t *testing.T) {
	t.Setenv("API_AUTH_ALLOWED_ORIGINS", "https://signer.example")
	t.Setenv("API_DATABASE_URL", "postgres://api@localhost/vks")
	t.Setenv("SIGNER_API_ADDRESS", "127.0.0.1:8080")
	t.Setenv("SIGNER_DATA_DIR", "/var/lib/vks-signer")
	unsetEnv(t, "SIGNER_DATABASE_URL")

	got, err := config.Load[config.APIEnv]()

	require.NoError(t, err)
	require.Equal(t, "postgres://api@localhost/vks", got.Database.URL.Reveal())
	require.Equal(t, "127.0.0.1:8080", got.SignerAPI.Address)
	require.Equal(t, "/var/lib/vks-signer", got.SignerData.Dir)
	require.Equal(t, 5*time.Second, got.SignerData.ShutdownTimeout)
}

// The API lifecycle windows and the probe port are read from configuration
// rather than fixed in the entrypoint, and their defaults are what an operator
// running the demo stack with nothing but the two required variables gets.
func TestLoadAPIEnvSuppliesLifecycleDefaults(t *testing.T) {
	t.Setenv("API_AUTH_ALLOWED_ORIGINS", "https://signer.example")
	t.Setenv("API_DATABASE_URL", "postgres://api@localhost/vks")
	t.Setenv("SIGNER_DATA_DIR", "/var/lib/vks-signer")
	unsetEnv(t, "SIGNER_API_ADDRESS")
	unsetEnv(t, "HEALTH_PORT")
	unsetEnv(t, "LOG_LEVEL")

	got, err := config.Load[config.APIEnv]()

	require.NoError(t, err)
	require.Equal(t, "127.0.0.1:8080", got.SignerAPI.Address)
	require.Equal(t, 5*time.Second, got.SignerAPI.ReadTimeout)
	require.Equal(t, 120*time.Second, got.SignerAPI.IdleTimeout)
	require.Equal(t, 5*time.Second, got.SignerAPI.ShutdownDelay)
	require.Equal(t, 15*time.Second, got.SignerAPI.ShutdownTimeout)
	require.Equal(t, 10*time.Second, got.HTTP.RequestTimeout)
	require.Equal(t, 256, got.HTTP.MaxInFlight)
	require.Equal(t, 5*time.Second, got.Postgres.ConnectTimeout)
	require.Equal(t, 5*time.Second, got.Postgres.AcquireTimeout)
	require.Equal(t, 35*time.Second, got.Postgres.QueryTimeout)
	require.Equal(t, 10*time.Second, got.Postgres.StartupTimeout)
	require.Equal(t, 8002, got.Health.Port)
	require.Equal(t, 8012, got.Metrics.Port)
	require.Empty(t, got.Reporter.DSN)
	require.Equal(t, "development", got.Reporter.Environment)
	require.Equal(t, zerolog.InfoLevel, got.Log.Level)
	require.Equal(t, 15*time.Minute, got.Pairing.AttemptTTL)
}

// The pairing attempt window is a cap this process puts on how long a
// manager's enrollment token may sit in its memory, so it must be positive:
// zero would mean an attempt that expires before the manager can read it, and
// a negative one would mean an attempt that never exists at all.
func TestLoadRefusesANonPositivePairingAttemptTTL(t *testing.T) {
	t.Setenv("API_AUTH_ALLOWED_ORIGINS", "https://signer.example")
	t.Setenv("API_DATABASE_URL", "postgres://api@localhost/vks")
	t.Setenv("SIGNER_DATA_DIR", "/var/lib/vks-signer")
	t.Setenv("SIGNER_PAIRING_ATTEMPT_TTL", "0s")

	_, err := config.Load[config.APIEnv]()

	require.Error(t, err)
}

// Port 0 is a legitimate listen address — it asks the kernel for any free
// port — and the library's own hostname_port rule refuses it. Both halves are
// asserted: the allowance is exactly one, and the host is still checked.
func TestLoadAcceptsAnEphemeralListenPort(t *testing.T) {
	t.Setenv("API_AUTH_ALLOWED_ORIGINS", "https://signer.example")
	t.Setenv("API_DATABASE_URL", "postgres://api@localhost/vks")
	t.Setenv("SIGNER_DATA_DIR", "/var/lib/vks-signer")
	t.Setenv("SIGNER_API_ADDRESS", "127.0.0.1:0")

	got, err := config.Load[config.APIEnv]()

	require.NoError(t, err)
	require.Equal(t, "127.0.0.1:0", got.SignerAPI.Address)

	t.Run("the host is still validated", func(t *testing.T) {
		t.Setenv("SIGNER_API_ADDRESS", "http://127.0.0.1:0")

		_, err := config.Load[config.APIEnv]()

		require.ErrorContains(t, err, "SIGNER_API_ADDRESS must be a valid hostname and port")
	})

	t.Run("a port outside the range is still refused", func(t *testing.T) {
		t.Setenv("SIGNER_API_ADDRESS", "127.0.0.1:99999")

		_, err := config.Load[config.APIEnv]()

		require.ErrorContains(t, err, "SIGNER_API_ADDRESS must be a valid hostname and port")
	})
}

// A silencing log level is refused rather than accepted: zerolog takes fatal,
// panic and disabled, and each of them mutes the process's own startup lines.
func TestLoadRefusesASilencingLogLevel(t *testing.T) {
	t.Setenv("API_AUTH_ALLOWED_ORIGINS", "https://signer.example")
	t.Setenv("API_DATABASE_URL", "postgres://api@localhost/vks")
	t.Setenv("SIGNER_DATA_DIR", "/var/lib/vks-signer")
	t.Setenv("LOG_LEVEL", "disabled")

	_, err := config.Load[config.APIEnv]()

	require.ErrorContains(t, err, "LOG_LEVEL")
}

func TestLoadSignerEnvUsesOnlySignerConfiguration(t *testing.T) {
	t.Setenv("SIGNER_DATABASE_URL", "postgres://signer@localhost/vks")
	t.Setenv("SIGNER_API_ADDRESS", "not-a-listen-address")
	t.Setenv("SIGNER_DATA_DIR", "/var/lib/vks-signer")
	unsetEnv(t, "API_DATABASE_URL")

	got, err := config.Load[config.SignerEnv]()

	require.NoError(t, err)
	require.Equal(t, "postgres://signer@localhost/vks", got.Database.URL.Reveal())
	require.Equal(t, "/var/lib/vks-signer", got.SignerData.Dir)
	require.Equal(t, 5*time.Second, got.SignerData.ShutdownTimeout)
	require.Equal(t, 5*time.Second, got.Postgres.ConnectTimeout)
	require.Equal(t, 8013, got.Metrics.Port)
	require.Empty(t, got.Reporter.DSN)
	require.Equal(t, "development", got.Reporter.Environment)
}

func TestLoadKeepsProcessDatabaseURLsIndependent(t *testing.T) {
	t.Setenv("API_AUTH_ALLOWED_ORIGINS", "https://signer.example")
	t.Setenv("API_DATABASE_URL", "postgres://api@localhost/vks")
	t.Setenv("SIGNER_DATABASE_URL", "postgres://signer@localhost/vks")
	t.Setenv("SIGNER_API_ADDRESS", "127.0.0.1:8080")
	t.Setenv("SIGNER_DATA_DIR", "/var/lib/vks-signer")

	apiEnv, err := config.Load[config.APIEnv]()
	require.NoError(t, err)

	signerEnv, err := config.Load[config.SignerEnv]()
	require.NoError(t, err)

	require.Equal(t, "postgres://api@localhost/vks", apiEnv.Database.URL.Reveal())
	require.Equal(t, "postgres://signer@localhost/vks", signerEnv.Database.URL.Reveal())
}

func TestLoadRejectsMalformedProcessConfiguration(t *testing.T) {
	t.Setenv("SIGNER_DATA_DIR", "/var/lib/vks-signer")

	t.Run("API validation failures are operator-facing and redact the database URL", func(t *testing.T) {
		t.Setenv("API_AUTH_ALLOWED_ORIGINS", "https://signer.example")
		t.Setenv("API_DATABASE_URL", "not-a-url-api-secret")
		t.Setenv("SIGNER_API_ADDRESS", "http://127.0.0.1:8080")

		_, err := config.Load[config.APIEnv]()

		require.ErrorContains(t, err, "API_DATABASE_URL must be an absolute URL; "+
			"SIGNER_API_ADDRESS must be a valid hostname and port, got http://127.0.0.1:8080")
		require.NotContains(t, err.Error(), "api-secret")
	})

	t.Run("signer database URL failure is operator-facing and redacted", func(t *testing.T) {
		t.Setenv("SIGNER_DATABASE_URL", "not-a-url-signer-secret")

		_, err := config.Load[config.SignerEnv]()

		require.ErrorContains(t, err, "SIGNER_DATABASE_URL must be an absolute URL")
		require.NotContains(t, err.Error(), "signer-secret")
	})

	t.Run("signer data directory", func(t *testing.T) {
		t.Setenv("SIGNER_DATABASE_URL", "postgres://signer@localhost/vks")
		t.Setenv("SIGNER_DATA_DIR", "")

		_, err := config.Load[config.SignerEnv]()

		require.ErrorContains(t, err, "SIGNER_DATA_DIR")
	})
}

type parameterizedValidationEnv struct {
	Minimum int    `env:"TEST_MINIMUM" envDefault:"3"     validate:"gte=3"`
	Maximum int    `env:"TEST_MAXIMUM" envDefault:"5"     validate:"lte=5"`
	Mode    string `env:"TEST_MODE"    envDefault:"alpha" validate:"oneof=alpha beta"`
}

func TestLoadRendersParameterizedValidationRules(t *testing.T) {
	t.Setenv("TEST_MINIMUM", "3")
	t.Setenv("TEST_MAXIMUM", "5")
	t.Setenv("TEST_MODE", "alpha")

	cases := []struct {
		name  string
		key   string
		value string
		want  string
	}{
		{
			name:  "minimum",
			key:   "TEST_MINIMUM",
			value: "2",
			want:  "TEST_MINIMUM must be at least 3, got 2",
		},
		{
			name:  "maximum",
			key:   "TEST_MAXIMUM",
			value: "6",
			want:  "TEST_MAXIMUM must be at most 5, got 6",
		},
		{
			name:  "closed set",
			key:   "TEST_MODE",
			value: "gamma",
			want:  "TEST_MODE must be one of [alpha beta], got gamma",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(tc.key, tc.value)

			_, err := config.Load[parameterizedValidationEnv]()

			require.ErrorContains(t, err, tc.want)
		})
	}
}

// The signer process runs beside the API on one host during development and in
// the qualification harness, so their probe defaults must differ. A shared
// default fails the second process to start, and the failure reads as if that
// process were at fault.
func TestTheTwoProcessesDefaultToDifferentProbePorts(t *testing.T) {
	t.Setenv("SIGNER_DATABASE_URL", "postgres://signer@127.0.0.1:5432/vks")
	t.Setenv("API_AUTH_ALLOWED_ORIGINS", "https://signer.example")
	t.Setenv("API_DATABASE_URL", "postgres://api@127.0.0.1:5432/vks")
	t.Setenv("SIGNER_DATA_DIR", "/var/lib/vks-signer")
	unsetEnv(t, "HEALTH_PORT")

	signer, err := config.Load[config.SignerEnv]()
	require.NoError(t, err)

	api, err := config.Load[config.APIEnv]()
	require.NoError(t, err)

	require.Equal(t, 8003, signer.Health.Port)
	require.Equal(t, 8002, api.Health.Port)
	require.NotEqual(t, signer.Health.Port, api.Health.Port)
}

// The metrics listener carries the same non-collision obligation as the probe
// listener above, and the qualification harness allocates a port for each of
// the two per process: api and signer default to different
// ports, and neither default collides with either process's own probe port.
func TestTheTwoProcessesDefaultToDifferentMetricsPorts(t *testing.T) {
	t.Setenv("SIGNER_DATABASE_URL", "postgres://signer@127.0.0.1:5432/vks")
	t.Setenv("API_AUTH_ALLOWED_ORIGINS", "https://signer.example")
	t.Setenv("API_DATABASE_URL", "postgres://api@127.0.0.1:5432/vks")
	t.Setenv("SIGNER_DATA_DIR", "/var/lib/vks-signer")
	unsetEnv(t, "HEALTH_PORT")
	unsetEnv(t, "METRICS_PORT")

	signer, err := config.Load[config.SignerEnv]()
	require.NoError(t, err)

	api, err := config.Load[config.APIEnv]()
	require.NoError(t, err)

	require.Equal(t, 8013, signer.Metrics.Port)
	require.Equal(t, 8012, api.Metrics.Port)

	ports := []int{api.Health.Port, api.Metrics.Port, signer.Health.Port, signer.Metrics.Port}
	seen := make(map[int]bool, len(ports))

	for _, port := range ports {
		require.False(t, seen[port], "port %d is claimed by more than one listener default", port)
		seen[port] = true
	}
}

// The operator destination is interpreted only when initializing the reporter.
func TestLoadAcceptsOperatorReporterDestination(t *testing.T) {
	t.Setenv("API_AUTH_ALLOWED_ORIGINS", "https://signer.example")
	t.Setenv("API_DATABASE_URL", "postgres://api@127.0.0.1:5432/vks")
	t.Setenv("SIGNER_DATA_DIR", "/var/lib/vks-signer")
	t.Setenv("SENTRY_DSN", "x")
	got, err := config.Load[config.APIEnv]()
	require.NoError(t, err)
	require.Equal(t, "x", got.Reporter.DSN.Reveal())
}

// Transport concurrency, queue capacity and polling bounds are not
// configurable through the deployment environment.
func TestTheNormativeRuntimeValuesAreNotConfigurable(t *testing.T) {
	t.Setenv("SIGNER_DATABASE_URL", "postgres://signer@127.0.0.1:5432/vks")
	t.Setenv("SIGNER_DATA_DIR", "/var/lib/vks-signer")

	// Set every name they would plausibly have had, then prove none of them
	// reached anything: config.SignerEnv has no field to receive them.
	for _, key := range []string{
		"SIGNER_HUB_PAIRING_POLL_INTERVAL",
		"SIGNER_CONTROL_QUEUE_CAPACITY",
		"SIGNER_CONTROL_CONCURRENCY",
		"SIGNER_MPC_CONCURRENCY",
	} {
		t.Setenv(key, "999")
	}

	loaded, err := config.Load[config.SignerEnv]()
	require.NoError(t, err)

	rendered := fmt.Sprintf("%+v", loaded.HubSession)
	require.NotContains(t, rendered, "999", "a normative runtime value was read from the environment")
	require.NotContains(t, rendered, "PairingPollInterval")
	require.NotContains(t, rendered, "ControlQueueCapacity")
	require.NotContains(t, rendered, "ControlConcurrency")
}

// The two window relations that are wrong rather than merely unusual: a
// heartbeat deadline at or below the beat interval ends every healthy session,
// and a reconnect maximum below the initial delay makes the FIRST delay the
// longest one. Both come from different lines of an environment file, so both
// are checked rather than trusted.
func TestInvertedSessionWindowsAreRefused(t *testing.T) {
	cases := []struct {
		name string
		key  string
		set  map[string]string
		want string
	}{
		{
			name: "a heartbeat deadline no wider than the beat interval",
			set:  map[string]string{"SIGNER_HUB_HEARTBEAT_INTERVAL": "30s", "SIGNER_HUB_HEARTBEAT_TIMEOUT": "30s"},
			want: "SIGNER_HUB_HEARTBEAT_TIMEOUT must be greater than SIGNER_HUB_HEARTBEAT_INTERVAL",
		},
		{
			name: "a reconnect maximum below the initial delay",
			set:  map[string]string{"SIGNER_HUB_BACKOFF_INITIAL": "30s", "SIGNER_HUB_BACKOFF_MAX": "1s"},
			want: "SIGNER_HUB_BACKOFF_MAX must be at least SIGNER_HUB_BACKOFF_INITIAL",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SIGNER_DATABASE_URL", "postgres://signer@127.0.0.1:5432/vks")
			t.Setenv("SIGNER_DATA_DIR", "/var/lib/vks-signer")

			for key, value := range tc.set {
				t.Setenv(key, value)
			}

			_, err := config.Load[config.SignerEnv]()

			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestLoadRejectsInvalidPostgresBudgets(t *testing.T) {
	t.Setenv("API_AUTH_ALLOWED_ORIGINS", "https://signer.example")
	t.Setenv("API_DATABASE_URL", "postgres://api@localhost/vks")
	t.Setenv("SIGNER_DATA_DIR", "/var/lib/vks-signer")
	for _, invalid := range []struct{ key, value string }{
		{"POSTGRES_ACQUIRE_TIMEOUT", "0s"},
		{"POSTGRES_STARTUP_TIMEOUT", "0s"},
		{"POSTGRES_QUERY_TIMEOUT", "0s"},
	} {
		t.Run(invalid.key+"="+invalid.value, func(t *testing.T) {
			t.Setenv(invalid.key, invalid.value)
			_, err := config.Load[config.APIEnv]()
			require.ErrorContains(t, err, invalid.key)
		})
	}
}
