package config_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// environments() in golden_test.go is spelled out, because a test cannot
// enumerate a package's types by reflection, and both the golden file and the
// credential check read it. This fails when service.go declares a per-binary
// environment that list lacks, so a new binary cannot slip past either.
func TestEveryEnvTypeIsListed(t *testing.T) {
	t.Parallel()

	parsed, err := parser.ParseFile(token.NewFileSet(), "service.go", nil, 0)
	require.NoError(t, err)

	listed := environments()

	for _, declaration := range parsed.Decls {
		general, ok := declaration.(*ast.GenDecl)
		if !ok || general.Tok != token.TYPE {
			continue
		}

		for _, spec := range general.Specs {
			typed, ok := spec.(*ast.TypeSpec)
			if ok && strings.HasSuffix(typed.Name.Name, "Env") {
				require.Contains(t, listed, typed.Name.Name,
					"%s is declared in service.go and missing from environments()", typed.Name.Name)
			}
		}
	}
}
