//nolint:testpackage // resolveRetired and the Validate hook are unexported mechanism, tested with their own tables
package config

import (
	"bytes"
	"maps"
	"reflect"
	"testing"

	"github.com/caarlos0/env/v11"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
)

type binaryA struct{}

type binaryB struct{}

// resolveForA resolves the table as the loader would for binary A.
func resolveForA(table []RetiredName, environment map[string]string) (map[string]string, error) {
	return resolveRetired(table, environment, reflect.TypeFor[binaryA]())
}

// The three states of a renamed variable, with the process
// environment never touched: every row passes its own map.
func TestResolveRetired(t *testing.T) {
	t.Parallel()

	table := []RetiredName{
		{Old: "OLD_ACCEPTED", New: "NEW_ACCEPTED", State: Accepted},
		{Old: "OLD_REFUSED", New: "NEW_REFUSED", State: Refused},
	}

	t.Run("an accepted old name is read under the new one", func(t *testing.T) {
		t.Parallel()

		environment := map[string]string{"OLD_ACCEPTED": "from-old"}

		got, err := resolveForA(table, environment)

		require.NoError(t, err)
		require.Equal(t, "from-old", got["NEW_ACCEPTED"])
		require.NotContains(t, environment, "NEW_ACCEPTED", "the caller's map must not be edited")
	})

	t.Run("an empty old value still counts as set", func(t *testing.T) {
		t.Parallel()

		got, err := resolveForA(table, map[string]string{"OLD_ACCEPTED": ""})

		require.NoError(t, err)
		require.Contains(t, got, "NEW_ACCEPTED")
	})

	t.Run("the new name wins when both are set", func(t *testing.T) {
		t.Parallel()

		got, err := resolveForA(table, map[string]string{"OLD_ACCEPTED": "old", "NEW_ACCEPTED": "new"})

		require.NoError(t, err)
		require.Equal(t, "new", got["NEW_ACCEPTED"])
	})

	t.Run("a refused old name fails the boot naming both", func(t *testing.T) {
		t.Parallel()

		_, err := resolveForA(table, map[string]string{"OLD_REFUSED": "x"})

		require.ErrorIs(t, err, errRetiredName)
		require.ErrorContains(t, err, "OLD_REFUSED")
		require.ErrorContains(t, err, "NEW_REFUSED")
	})

	t.Run("a refused name is fine once the new one is set", func(t *testing.T) {
		t.Parallel()

		_, err := resolveForA(table, map[string]string{"OLD_REFUSED": "x", "NEW_REFUSED": "y"})

		require.NoError(t, err)
	})

	t.Run("every refused name is reported, not the first", func(t *testing.T) {
		t.Parallel()

		many := []RetiredName{
			{Old: "OLD_ONE", New: "NEW_ONE", State: Refused},
			{Old: "OLD_TWO", New: "NEW_TWO", State: Refused},
		}

		environment := map[string]string{"OLD_ONE": "x", "OLD_TWO": "y"}

		_, err := resolveForA(many, environment)

		require.ErrorIs(t, err, errRetiredName)
		require.ErrorContains(t, err, "OLD_ONE")
		require.ErrorContains(t, err, "NEW_ONE")
		require.ErrorContains(t, err, "OLD_TWO")
		require.ErrorContains(t, err, "NEW_TWO")
	})

	t.Run("a scoped entry concerns only its binaries", func(t *testing.T) {
		t.Parallel()

		scoped := []RetiredName{{
			Old: "OLD_SCOPED", New: "NEW_SCOPED", State: Refused,
			Binaries: []reflect.Type{reflect.TypeFor[binaryA]()},
		}}
		environment := map[string]string{"OLD_SCOPED": "x"}

		_, err := resolveRetired(scoped, environment, reflect.TypeFor[binaryA]())
		require.ErrorIs(t, err, errRetiredName)

		_, err = resolveRetired(scoped, environment, reflect.TypeFor[binaryB]())
		require.NoError(t, err, "another binary's use of the name is not this entry's business")
	})

	t.Run("a deleted entry is an unknown variable and nothing more", func(t *testing.T) {
		t.Parallel()

		got, err := resolveForA(nil, map[string]string{"OLD_ACCEPTED": "x"})

		require.NoError(t, err)
		require.NotContains(t, got, "NEW_ACCEPTED")
	})
}

type hookEnv struct {
	Low  int `env:"HOOK_LOW"  envDefault:"1"`
	High int `env:"HOOK_HIGH" envDefault:"2"`
}

func (e hookEnv) Validate() error {
	if e.High <= e.Low {
		return errInvalidConfig
	}

	return nil
}

// The hook is the one place for a rule that compares two fields. It runs after
// the tag pass, on the type Load was given, and its refusal is the load's.
func TestLoadCallsTheValidateHook(t *testing.T) {
	t.Parallel()

	t.Run("a refusal from the hook is the load's refusal", func(t *testing.T) {
		t.Parallel()

		_, err := LoadWithOptions[hookEnv](
			env.Options{Environment: map[string]string{"HOOK_LOW": "5", "HOOK_HIGH": "3"}},
		)

		require.ErrorIs(t, err, errInvalidConfig)
	})

	t.Run("a clean value passes", func(t *testing.T) {
		t.Parallel()

		cfg, err := LoadWithOptions[hookEnv](
			env.Options{Environment: map[string]string{"HOOK_LOW": "1", "HOOK_HIGH": "3"}},
		)

		require.NoError(t, err)
		require.Equal(t, 3, cfg.High)
	})
}

// LoadWithOptions is the same loader as Load: an offline command's environment
// map reaches the validators too.
func TestLoadWithOptionsStillValidates(t *testing.T) {
	t.Parallel()

	_, err := LoadWithOptions[SignerEnv](env.Options{Environment: map[string]string{
		"SIGNER_DATABASE_URL":     "postgres://localhost/app",
		"SIGNER_DATA_DIR":         "/var/lib/vks-signer",
		"SIGNER_HUB_DIAL_TIMEOUT": "0s",
	}})

	require.ErrorContains(t, err, "SIGNER_HUB_DIAL_TIMEOUT must be greater than 0")
}

// The backup queue holds at most 256 frames whatever an operator sets: its
// memory is its capacity times the largest frame a hub may send.
func TestTheBackupQueueCapacityIsBounded(t *testing.T) {
	t.Parallel()

	signer := func(capacity string) (SignerEnv, error) {
		return LoadWithOptions[SignerEnv](env.Options{Environment: map[string]string{
			"SIGNER_DATABASE_URL":          "postgres://localhost/app",
			"SIGNER_DATA_DIR":              "/var/lib/vks-signer",
			"SIGNER_BACKUP_QUEUE_CAPACITY": capacity,
		}})
	}

	_, err := signer("257")
	require.ErrorContains(t, err, "SIGNER_BACKUP_QUEUE_CAPACITY must be at most 256")

	_, err = signer("0")
	require.ErrorContains(t, err, "SIGNER_BACKUP_QUEUE_CAPACITY must be greater than 0")

	loaded, err := signer("256")
	require.NoError(t, err)
	require.Equal(t, 256, loaded.HubSession.BackupQueueCapacity)

	_, err = LoadWithOptions[SignerEnv](env.Options{Environment: map[string]string{
		"SIGNER_DATABASE_URL":             "postgres://localhost/app",
		"SIGNER_DATA_DIR":                 "/var/lib/vks-signer",
		"SIGNER_BACKUP_KEY_PASS_INTERVAL": "0s",
	}})
	require.ErrorContains(t, err, "SIGNER_BACKUP_KEY_PASS_INTERVAL must be greater than 0")
}

type hostEnv struct {
	Domains string `env:"HOST_DOMAINS" envDefault:"example.com" validate:"hostname_rfc1123"`
	Level   string `env:"HOST_LEVEL"   envDefault:"abc"         validate:"alpha"`
}

// A stock tag an operator has no word for must still read as a sentence: a
// hostname is named in words, and a tag that takes no parameter is not rendered
// with a dangling "=".
func TestLoadNamesStockTagsInWords(t *testing.T) {
	t.Parallel()

	_, err := LoadWithOptions[hostEnv](env.Options{Environment: map[string]string{"HOST_DOMAINS": "bad_host!"}})
	require.ErrorContains(t, err, "HOST_DOMAINS must be a hostname, got bad_host!")

	_, err = LoadWithOptions[hostEnv](env.Options{Environment: map[string]string{"HOST_LEVEL": "1"}})
	require.ErrorContains(t, err, "HOST_LEVEL must be alpha, got 1")
	require.NotContains(t, err.Error(), "alpha=")
}

type sizeEnv struct {
	Key   string   `env:"SIZE_KEY"   envDefault:"abcdefgh" validate:"min=8"`
	Salt  string   `env:"SIZE_SALT"  envDefault:"abcd"     validate:"len=4"`
	Hosts []string `env:"SIZE_HOSTS" envDefault:"a,b,c"    validate:"min=3"`
	Count int      `env:"SIZE_COUNT" envDefault:"5"        validate:"min=3"`
}

// A size bound on a string or a list says what it counts, and on a number it does
// not: "at least 8" for a key would be read as a value.
func TestLoadNamesSizeBoundsByWhatTheyCount(t *testing.T) {
	t.Parallel()

	cases := []struct{ name, value, want string }{
		{"SIZE_KEY", "short", "SIZE_KEY must be at least 8 characters, got short"},
		{"SIZE_SALT", "toolong", "SIZE_SALT must be exactly 4 characters, got toolong"},
		{"SIZE_COUNT", "2", "SIZE_COUNT must be at least 3, got 2"},
		{"SIZE_HOSTS", "a", "SIZE_HOSTS must be at least 3 in length, got [a]"},
	}

	for _, tc := range cases {
		_, err := LoadWithOptions[sizeEnv](env.Options{Environment: map[string]string{tc.name: tc.value}})
		require.ErrorContains(t, err, tc.want)
	}
}

// apiEnvironment is the least an API process needs to load, plus extra.
func apiEnvironment(extra map[string]string) map[string]string {
	environment := map[string]string{
		"API_AUTH_ALLOWED_ORIGINS": "https://signer.example",
		"API_DATABASE_URL":         "postgres://api@localhost/vks",
		"SIGNER_DATA_DIR":          "/var/lib/vks-signer",
	}

	maps.Copy(environment, extra)

	return environment
}

// API_HTTP_MAX_IN_FLIGHT was renamed to API_HTTP_CONCURRENCY. Deployments that
// still set the old name keep their limit and are told, once, what to set
// instead. The test swaps the process-wide logger to read that warning, so it
// is not parallel.
//
//nolint:paralleltest // swaps the process-wide logger
func TestTheRenamedRequestLimitIsStillRead(t *testing.T) {
	t.Run("the old name alone sets the limit and warns", func(t *testing.T) {
		var logs bytes.Buffer

		previous := log.Logger
		log.Logger = zerolog.New(zerolog.SyncWriter(&logs))

		t.Cleanup(func() { log.Logger = previous })

		got, err := LoadWithOptions[APIEnv](env.Options{
			Environment: apiEnvironment(map[string]string{"API_HTTP_MAX_IN_FLIGHT": "17"}),
		})

		require.NoError(t, err)
		require.Equal(t, 17, got.HTTP.MaxInFlight)
		require.Equal(t, 1, bytes.Count(logs.Bytes(), []byte("API_HTTP_MAX_IN_FLIGHT")),
			"exactly one warning names the old name")
		require.Contains(t, logs.String(), "API_HTTP_CONCURRENCY", "the warning names the new name")
	})

	t.Run("the new name wins when both are set", func(t *testing.T) {
		got, err := LoadWithOptions[APIEnv](env.Options{
			Environment: apiEnvironment(map[string]string{
				"API_HTTP_MAX_IN_FLIGHT": "17",
				"API_HTTP_CONCURRENCY":   "33",
			}),
		})

		require.NoError(t, err)
		require.Equal(t, 33, got.HTTP.MaxInFlight)
	})

	t.Run("the signer process does not read the old name", func(t *testing.T) {
		got, err := resolveRetired(retiredNames, map[string]string{"API_HTTP_MAX_IN_FLIGHT": "17"},
			reflect.TypeFor[SignerEnv]())

		require.NoError(t, err)
		require.NotContains(t, got, "API_HTTP_CONCURRENCY")
	})
}
