package config_test

import (
	"flag"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/gokern/secret"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/config"
)

// updateGolden rewrites testdata/env.golden instead of comparing against it.
//
//nolint:gochecknoglobals // a test flag is registered once at package scope
var updateGolden = flag.Bool("update", false, "rewrite testdata/env.golden")

var credentialName = regexp.MustCompile(`(?i)(TOKEN|SECRET|PASSWORD|API_KEY|_KEY$|DSN|_URL$|HEADERS?)`)

// notCredentials is the one place a variable the pattern above matches is allowed
// to stay a plain value: its name says "PASSWORD" or "KEY" and its value is a
// duration, a path or a public endpoint that carries no credential. Each entry is
// the variable's name and the reason it is not one; an entry without a reason
// fails the test, and so does one whose variable is declared secret or is no
// longer declared (a stale exclusion hides the next plain credential that reuses
// the name). A new exclusion is an entry here, never a skip inside the test.
//
//nolint:gochecknoglobals // a table of test data, read once
var notCredentials = map[string]string{
	"API_AUTH_TEMP_PASSWORD_TTL": "a duration: how long a temporary password lives, not the password",
}

// environments is every binary's environment type, in the order the golden file
// lists them.
func environments() map[string]reflect.Type {
	return map[string]reflect.Type{
		"APIEnv":    reflect.TypeFor[config.APIEnv](),
		"SignerEnv": reflect.TypeFor[config.SignerEnv](),
	}
}

// goldenRows renders one row per declared variable: name, Go type, default,
// required, secret. Component structs are walked through whatever field holds
// them; a variable is any field carrying an `env` tag.
func goldenRows(t reflect.Type, rows *[]string) {
	for field := range t.Fields() {
		name, options, tagged := strings.Cut(field.Tag.Get("env"), ",")
		if !tagged && name == "" {
			if field.Type.Kind() == reflect.Struct {
				goldenRows(field.Type, rows)
			}

			continue
		}

		required := strings.Contains(","+options+",", ",required,")
		isSecret := strings.Contains(field.Type.String(), reflect.TypeFor[secret.Value]().String())

		*rows = append(*rows, fmt.Sprintf("%s | %s | default=%q | required=%t | secret=%t",
			name, field.Type, field.Tag.Get("envDefault"), required, isSecret))
	}
}

func renderGolden() string {
	envs := environments()
	names := make([]string, 0, len(envs))

	for name := range envs {
		names = append(names, name)
	}

	slices.Sort(names)

	var out strings.Builder

	for _, name := range names {
		var rows []string

		goldenRows(envs[name], &rows)
		slices.Sort(rows)

		fmt.Fprintf(&out, "## %s\n%s\n\n", name, strings.Join(rows, "\n"))
	}

	return out.String()
}

// TestEnvironmentGolden pins every declared variable (name, type, default,
// required, secret) per binary, so a change to configuration shows as a diff of
// this file rather than as a deployment surprise. Regenerate with `-update`.
func TestEnvironmentGolden(t *testing.T) {
	t.Parallel()

	got := renderGolden()

	if *updateGolden {
		require.NoError(t, os.WriteFile("testdata/env.golden", []byte(got), 0o600))

		return
	}

	want, err := os.ReadFile("testdata/env.golden")
	require.NoError(t, err)
	require.Equal(t, string(want), got)
}

// TestCredentialNamedFieldsAreSecret fails when a variable whose name says it
// carries a credential is declared as a plain string or map: secrecy comes from
// the type, so a plain string prints in clear in any dump. A variable that
// matches the name pattern and is not a credential is listed in notCredentials
// with its reason; nothing else excuses it.
func TestCredentialNamedFieldsAreSecret(t *testing.T) {
	t.Parallel()

	used := map[string]bool{}

	for envName, envType := range environments() {
		var rows []string

		goldenRows(envType, &rows)

		for _, row := range rows {
			parts := strings.Split(row, " | ")
			variable, isSecret := parts[0], parts[len(parts)-1] == "secret=true"

			if !credentialName.MatchString(variable) {
				continue
			}

			reason, excluded := notCredentials[variable]
			if !excluded {
				require.True(t, isSecret, "%s: %s is credential-named but not a secret.Value", envName, variable)

				continue
			}

			require.NotEmpty(t, reason, "%s is excluded without a reason", variable)
			require.False(t, isSecret, "%s is a secret.Value: drop it from notCredentials", variable)

			used[variable] = true
		}
	}

	for variable := range notCredentials {
		require.True(t, used[variable],
			"%s is excluded but no environment declares it as a plain credential-named variable", variable)
	}
}
