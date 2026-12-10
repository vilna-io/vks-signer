package config_test

import (
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/config"
)

// The reporter environment must refuse a misspelled bucket under its public name.
func TestReporterEnvironmentRefusesUnknownBucket(t *testing.T) {
	t.Setenv("API_AUTH_ALLOWED_ORIGINS", "https://signer.example")
	t.Setenv("API_DATABASE_URL", "postgres://api@127.0.0.1:5432/vks")
	t.Setenv("SIGNER_DATA_DIR", "/var/lib/vks-signer")
	t.Setenv("SENTRY_ENVIRONMENT", "development")
	_, err := config.Load[config.APIEnv]()
	require.NoError(t, err, "the baseline must be valid before testing the reporter refusal")

	t.Setenv("SENTRY_ENVIRONMENT", "prod")
	_, err = config.Load[config.APIEnv]()
	require.ErrorContains(t, err, "SENTRY_ENVIRONMENT must be one of [development staging production]")
}

// setAPIEnvironment sets the variables the API binary requires.
func setAPIEnvironment(t *testing.T) {
	t.Helper()

	t.Setenv("API_AUTH_ALLOWED_ORIGINS", "https://signer.example")
	t.Setenv("API_DATABASE_URL", "postgres://api@127.0.0.1:5432/vks")
	t.Setenv("SIGNER_DATA_DIR", "/var/lib/vks-signer")
}

// SENTRY_SAMPLE_RATE is a fraction of reports, 0 meaning off: an out-of-range value
// is a boot refusal rather than the client's silent clamp (10 for "ten percent"
// would be "all"), and the default sends every report.
func TestLoadRangeChecksTheReportSampleRate(t *testing.T) {
	for value, ok := range map[string]bool{"0": true, "0.25": true, "1": true, "-0.1": false, "1.5": false, "10": false} {
		t.Run(value, func(t *testing.T) {
			setAPIEnvironment(t)
			t.Setenv("SENTRY_SAMPLE_RATE", value)

			got, err := config.Load[config.APIEnv]()
			if !ok {
				require.ErrorContains(t, err, "SENTRY_SAMPLE_RATE")

				return
			}

			require.NoError(t, err)

			want, parseErr := strconv.ParseFloat(value, 64)
			require.NoError(t, parseErr)
			require.InDelta(t, want, got.Reporter.SampleRate, 0)
		})
	}
}

//nolint:paralleltest // sets the environment through t.Setenv.
func TestReportSampleRateDefaultsToEveryReport(t *testing.T) {
	setAPIEnvironment(t)

	got, err := config.Load[config.APIEnv]()
	require.NoError(t, err)
	require.InDelta(t, 1.0, got.Reporter.SampleRate, 0)
}

// OTEL_TRACES_ENDPOINT is the full signal URL and unset means no exporter. A value
// that is not an absolute http or https URL boots clean and exports nothing, so it
// is refused at load, and the refusal never echoes the value, which may carry a
// credential.
func TestLoadChecksTheTracesEndpointShape(t *testing.T) {
	for value, ok := range map[string]bool{
		"": true, "http://collector:4318/v1/traces": true, "https://collector/v1/traces": true,
		"collector:4318": false, "ftp://collector/v1/traces": false, "/v1/traces": false,
	} {
		t.Run(value, func(t *testing.T) {
			setAPIEnvironment(t)
			t.Setenv("OTEL_TRACES_ENDPOINT", value)

			got, err := config.Load[config.APIEnv]()
			if !ok {
				require.ErrorContains(t, err, "OTEL_TRACES_ENDPOINT")
				require.NotContains(t, err.Error(), value)

				return
			}

			require.NoError(t, err)
			require.Equal(t, value, got.Tracing.Endpoint.Reveal())
		})
	}
}
