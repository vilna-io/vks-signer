package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

// TestMain arms the leak barrier every test package carries.
func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

const password = "s3cret"

var errFake = errors.New("fake failure")

// fakeDatabase hands out a URL that carries a password and records its removal.
type fakeDatabase struct {
	stopped int
}

func (f *fakeDatabase) open(context.Context) (string, func(context.Context) error, error) {
	return "postgres://dbml:" + password + "@localhost:5432/db?sslmode=disable", func(context.Context) error {
		f.stopped++

		return nil
	}, nil
}

// fakeTools records each call and plays db2dbml: it writes rendered to the -o path.
type fakeTools struct {
	calls    []string
	failOn   string
	rendered string
}

func (f *fakeTools) run(_ context.Context, _, name string, args ...string) ([]byte, error) {
	line := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, line)

	if f.failOn != "" && strings.HasSuffix(line, f.failOn) {
		return []byte("could not connect to postgres://dbml:" + password + "@localhost:5432/db"), errFake
	}

	if name == "db2dbml" {
		for i, arg := range args {
			if arg == "-o" {
				return nil, os.WriteFile(args[i+1], []byte(f.rendered), 0o600)
			}
		}
	}

	return nil, nil
}

func TestRunRoundTripsThenWritesTheMap(t *testing.T) {
	t.Parallel()

	destination := filepath.Join(t.TempDir(), "schema.dbml")
	tools := &fakeTools{rendered: "Table \"t\" {}\n"}
	source := &fakeDatabase{}

	require.NoError(t, run(t.Context(), "/repo", destination, source, tools.run))

	url := "postgres://dbml:" + password + "@localhost:5432/db?sslmode=disable"
	migrations := "/repo/database/postgres/migrations"
	require.Equal(t, []string{
		"migrate -database " + url + " -path " + migrations + " up",
		"migrate -database " + url + " -path " + migrations + " down -all",
		"migrate -database " + url + " -path " + migrations + " up",
		"db2dbml postgres " + strings.Replace(
			url,
			"?",
			"?schemas=public&",
			1,
		) + " -o " + tools.calls[3][strings.LastIndex(tools.calls[3], "-o ")+3:],
	}, tools.calls)

	written, err := os.ReadFile(destination)
	require.NoError(t, err)
	require.Equal(t, banner+tools.rendered, string(written))
	require.Equal(t, 1, source.stopped, "the database is removed after a successful run")
}

func TestRunFailureKeepsTheOldMapAndHidesThePassword(t *testing.T) {
	t.Parallel()

	destination := filepath.Join(t.TempDir(), "schema.dbml")
	require.NoError(t, os.WriteFile(destination, []byte("old map"), 0o600))

	tools := &fakeTools{failOn: "down -all", rendered: "new"}
	source := &fakeDatabase{}

	err := run(t.Context(), "/repo", destination, source, tools.run)
	require.ErrorIs(t, err, errFake)
	require.NotContains(t, err.Error(), password)
	require.Contains(t, err.Error(), "could not connect")
	require.Len(t, tools.calls, 2, "nothing runs after the failed step")

	kept, readErr := os.ReadFile(destination)
	require.NoError(t, readErr)
	require.Equal(t, "old map", string(kept))
	require.Equal(t, 1, source.stopped, "the database is removed after a failed run")
}

func TestRunRefusesEmptyOutput(t *testing.T) {
	t.Parallel()

	destination := filepath.Join(t.TempDir(), "schema.dbml")
	require.NoError(t, os.WriteFile(destination, []byte("old map"), 0o600))

	tools := &fakeTools{rendered: " \n"}

	err := run(t.Context(), "/repo", destination, &fakeDatabase{}, tools.run)
	require.ErrorIs(t, err, errEmptyOutput)

	kept, readErr := os.ReadFile(destination)
	require.NoError(t, readErr)
	require.Equal(t, "old map", string(kept))
}

func TestCleanURLDropsOnlyPgxParameters(t *testing.T) {
	t.Parallel()

	cleaned, err := cleanURL("postgres://u:p@h:5432/d?sslmode=disable&pool_max_conns=4&default_query_exec_mode=exec")
	require.NoError(t, err)
	require.Equal(t, "postgres://u:p@h:5432/d?sslmode=disable", cleaned.String())

	for _, bad := range []string{"mysql://u@h/d", "postgres:///d", "not a url"} {
		_, err = cleanURL(bad)
		require.ErrorIs(t, err, errURL, bad)
	}
}
