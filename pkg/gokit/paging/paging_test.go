package paging_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/pkg/gokit/paging"
)

func TestPagerSQLInterfaceIsRestrictedToRepositoryParameters(t *testing.T) {
	t.Parallel()

	_, testFile, _, ok := runtime.Caller(0)
	require.True(t, ok)

	parsed, err := parser.ParseFile(
		token.NewFileSet(), filepath.Join(filepath.Dir(testFile), "pager_sql.go"), nil, 0,
	)
	require.NoError(t, err)

	var methods []string
	ast.Inspect(parsed, func(node ast.Node) bool {
		spec, isTypeSpec := node.(*ast.TypeSpec)
		if !isTypeSpec || spec.Name.Name != "PagerSQL" {
			return true
		}
		interfaceType, isInterface := spec.Type.(*ast.InterfaceType)
		require.True(t, isInterface)
		for _, method := range interfaceType.Methods.List {
			for _, name := range method.Names {
				methods = append(methods, name.Name)
			}
		}

		return false
	})
	slices.Sort(methods)
	require.Equal(t, []string{"Desc", "Limit", "Offset", "OrderBy"}, methods)
}

func TestDomainCollectionsDoNotExposeCompetingPageSeam(t *testing.T) {
	t.Parallel()

	_, testFile, _, ok := runtime.Caller(0)
	require.True(t, ok)
	repositoryRoot := filepath.Clean(filepath.Join(filepath.Dir(testFile), "..", "..", ".."))
	domainFiles := []string{
		"internal/domain/account/account.go",
		"internal/domain/audit/audit.go",
		"internal/domain/transaction/transaction.go",
		"internal/domain/vault/vault.go",
	}

	for _, domainFile := range domainFiles {
		t.Run(domainFile, func(t *testing.T) {
			t.Parallel()

			parsed, err := parser.ParseFile(
				token.NewFileSet(), filepath.Join(repositoryRoot, domainFile), nil, 0,
			)
			require.NoError(t, err)

			ast.Inspect(parsed, func(node ast.Node) bool {
				spec, isTypeSpec := node.(*ast.TypeSpec)
				if isTypeSpec {
					require.NotEqual(t, "Page", spec.Name.Name, "use paging.PagerSQL instead")
				}

				return true
			})
		})
	}
}

type orderBy string

const (
	orderByCreatedAt orderBy = "created_at"
	orderByState     orderBy = "state"
)

func testRules() paging.Rules[orderBy] {
	return paging.Rules[orderBy]{
		MaxLimit:     100,
		DefaultLimit: 30,
		DefaultOrder: orderByCreatedAt,
		AllowedOrder: []orderBy{orderByCreatedAt, orderByState},
	}.MustValid()
}

func TestRulesNewNormalizesAndValidatesRawInput(t *testing.T) {
	t.Parallel()

	t.Run("defaults non-positive limit and page", func(t *testing.T) {
		t.Parallel()

		pager, err := testRules().New(0, 0, "", true)
		require.NoError(t, err)
		require.Equal(t, uint64(30), pager.Limit())
		require.Equal(t, uint64(1), pager.Page())
		require.Equal(t, orderByCreatedAt, pager.OrderBy())
		require.True(t, pager.OrderDesc())
	})

	t.Run("clamps a limit above the maximum", func(t *testing.T) {
		t.Parallel()

		pager, err := testRules().New(1000, 1, "state", false)
		require.NoError(t, err)
		require.Equal(t, uint64(100), pager.Limit())
		require.Equal(t, orderByState, pager.OrderBy())
	})

	t.Run("rejects an order field outside the closed vocabulary", func(t *testing.T) {
		t.Parallel()

		_, err := testRules().New(30, 1, "not_a_column", false)
		require.ErrorIs(t, err, paging.ErrInvalidOrderBy)
	})
}

func TestPagerOffsetClampsBeforeIntegerOverflow(t *testing.T) {
	t.Parallel()

	pager, err := testRules().New(100, math.MaxInt, "", false)
	require.NoError(t, err)
	require.Equal(t, uint64(math.MaxInt64), pager.Offset())
}

func TestPagerExposesRestrictedViewsAndResponseMetadata(t *testing.T) {
	t.Parallel()

	pager, err := testRules().New(30, 3, "state", true)
	require.NoError(t, err)

	sql := pager.ToPagerSQL()
	require.Equal(t, uint64(30), sql.Limit())
	require.Equal(t, uint64(60), sql.Offset())
	require.Equal(t, "state", sql.OrderBy())
	require.True(t, sql.Desc())

	params := pager.ToPagerParams()
	require.Equal(t, uint64(30), params.Limit())
	require.Equal(t, uint64(3), params.Page())
	require.Equal(t, "state", params.OrderBy())
	require.True(t, params.Desc())
	require.Equal(t, uint64(1), params.TotalPages(0))
	require.Equal(t, uint64(4), params.TotalPages(91))
}

func TestSortFieldValidateRejectsAnEmptyFieldAfterDirectionPrefix(t *testing.T) {
	t.Parallel()

	require.NoError(t, paging.SortField("").Validate())
	require.NoError(t, paging.SortField("-state").Validate())
	require.ErrorIs(t, paging.SortField("-").Validate(), paging.ErrInvalidOrderBy)
}

func TestRulesMustValidRejectsUnsafeConfigurations(t *testing.T) {
	t.Parallel()

	unsafeRules := []paging.Rules[orderBy]{
		{MaxLimit: 100, DefaultLimit: 30, DefaultOrder: orderByCreatedAt},
		{MaxLimit: 100, DefaultLimit: 30, DefaultOrder: "missing", AllowedOrder: []orderBy{orderByCreatedAt}},
		{DefaultLimit: 30, DefaultOrder: orderByCreatedAt, AllowedOrder: []orderBy{orderByCreatedAt}},
		{MaxLimit: 30, DefaultLimit: 100, DefaultOrder: orderByCreatedAt, AllowedOrder: []orderBy{orderByCreatedAt}},
	}
	for _, rules := range unsafeRules {
		require.Panics(t, func() { rules.MustValid() })
	}

	_, err := testRules().New(30, 1, "unknown", false)
	require.ErrorIs(t, err, paging.ErrInvalidOrderBy)
}
