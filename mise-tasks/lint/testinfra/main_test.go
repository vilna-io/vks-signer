package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

// TestMain arms the leak barrier the sibling lint:goleak checks every package for.
func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func write(t *testing.T, root, name, source string) {
	t.Helper()

	path := filepath.Join(root, filepath.FromSlash(name))
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, []byte(source), 0o600))
}

func TestRunFindings(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		file   string
		source string
		want   int
	}{
		{"os.Getenv in a test", "a/a_test.go", "package a\nimport \"os\"\nfunc f() { _ = os.Getenv(\"POSTGRES_URL\") }\n", 1},
		{"os.LookupEnv in a test", "a/a_test.go", "package a\nimport \"os\"\nfunc f() { _, _ = os.LookupEnv(\"X\") }\n", 1},
		{"aliased os", "a/a_test.go", "package a\nimport o \"os\"\nfunc f() { _ = o.Getenv(\"X\") }\n", 1},
		{"env.Parse in a test", "a/a_test.go", "package a\nimport \"github.com/caarlos0/env/v11\"\nfunc f() { _ = env.Parse(nil) }\n", 1},
		{"generic env.ParseAs", "a/a_test.go", "package a\nimport \"github.com/caarlos0/env/v11\"\nfunc f() { _, _ = env.ParseAs[int]() }\n", 1},
		{"aliased env", "a/a_test.go", "package a\nimport e \"github.com/caarlos0/env/v11\"\nfunc f() { _ = e.Parse(nil) }\n", 1},
		{"shared fixture", "testutil/db/db.go", "package db\nimport \"os\"\nfunc F() string { return os.Getenv(\"X\") }\n", 1},
		{"production file", "a/a.go", "package a\nimport \"os\"\nfunc F() string { return os.Getenv(\"X\") }\n", 0},
		{"config tests", "config/c_test.go", "package config\nimport \"os\"\nfunc f() { _ = os.Getenv(\"X\") }\n", 0},
		{"testdata", "a/testdata/t_test.go", "package t\nimport \"os\"\nfunc f() { _ = os.Getenv(\"X\") }\n", 0},
		{"t.Setenv writes", "a/a_test.go", "package a\nimport \"testing\"\nfunc f(t *testing.T) { t.Setenv(\"X\", \"1\") }\n", 0},
		{"word in a comment", "a/a_test.go", "package a\n// os.Getenv(\"X\")\nfunc f() { _ = \"os.Getenv\" }\n", 0},
		{"allowed with a reason", "a/a_test.go", "package a\nimport \"os\"\nfunc f() { _ = os.Getenv(\"LIVE\") } // testinfra:allow opt-in live provider check\n", 0},
		{"allowed, spaced marker", "a/a_test.go", "package a\nimport \"os\"\nfunc f() { _ = os.Getenv(\"LIVE\") } //   testinfra:allow   opt-in\n", 0},
		{"bare marker", "a/a_test.go", "package a\nimport \"os\"\nfunc f() { _ = os.Getenv(\"LIVE\") } // testinfra:allow\n", 1},
		{"blank reason", "a/a_test.go", "package a\nimport \"os\"\nfunc f() { _ = os.Getenv(\"LIVE\") } // testinfra:allow   \n", 1},
		{"marker on another line", "a/a_test.go", "package a\nimport \"os\"\n// testinfra:allow elsewhere\nfunc f() { _ = os.Getenv(\"LIVE\") }\n", 1},
		{"another Getenv", "a/a_test.go", "package a\nimport \"example.com/os\"\nfunc f() { _ = os.Getenv(\"X\") }\n", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			root := filepath.Join(t.TempDir(), "internal")
			write(t, root, tc.file, tc.source)

			var stderr bytes.Buffer

			code := run([]string{root}, &bytes.Buffer{}, &stderr)
			if tc.want == 0 {
				require.Equal(t, exitOK, code, stderr.String())

				return
			}

			require.Equal(t, exitFindings, code, stderr.String())
			require.Equal(t, tc.want, bytes.Count(stderr.Bytes(), []byte("reads the environment")))
		})
	}
}

func TestRunUnparsableFile(t *testing.T) {
	t.Parallel()

	root := filepath.Join(t.TempDir(), "internal")
	write(t, root, "a/a_test.go", "package a\nfunc (")

	var stderr bytes.Buffer

	require.Equal(t, exitError, run([]string{root}, &bytes.Buffer{}, &stderr))
	require.Contains(t, stderr.String(), "a_test.go")
}
