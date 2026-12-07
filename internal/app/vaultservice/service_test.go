package vaultservice_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

func TestListAndCountValidatesBeforeOpeningAConsistentRead(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{}
	service := testNew(t, testDeps{
		auditor:      nil,
		domainMapper: vaultservice.NewDomainMapper(),
		identity:     nil,
		manager:      manager,
		repo:         repo,
		respMapper:   vaultservice.NewRespMapper(),
		now:          testNow,
	})

	_, err := service.ListAndCount(t.Context(), vaultservice.ListDTO{
		Pagination: vaultservice.Pagination{SortBy: "-"},
	})
	require.Error(t, err)
	require.ErrorIs(t, err, errorz.VaultSortInvalid)
	require.Zero(t, manager.consistentReadCalls)
	require.Zero(t, repo.selectCalls)
}

func TestListAndCountReturnsValidatedPagerMetadata(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{total: 11}
	service := testNew(t, testDeps{
		auditor:      nil,
		domainMapper: vaultservice.NewDomainMapper(),
		identity:     nil,
		manager:      manager,
		repo:         repo,
		respMapper:   vaultservice.NewRespMapper(),
		now:          testNow,
	})

	result, err := service.ListAndCount(t.Context(), vaultservice.ListDTO{
		Pagination: vaultservice.Pagination{SortBy: "-state", Limit: 5, Page: 2},
	})
	require.NoError(t, err)
	require.Equal(t, int64(11), result.Pager.Total)
	require.Equal(t, int64(5), result.Pager.Limit)
	require.Equal(t, int64(2), result.Pager.Page)
	require.Equal(t, "state", result.Pager.OrderBy)
	require.True(t, result.Pager.Desc)
	require.Equal(t, int64(3), result.Pager.TotalPages)
	require.Equal(t, uint64(5), repo.pager.Offset())
}

// Find turns absence into the public NotFound sentinel rather than a nil the
// caller has to re-interpret: the operation named
// a row and demanded it.
func TestFindReportsAnUnknownVaultAsTheNotFoundSentinel(t *testing.T) {
	t.Parallel()

	service := testNew(t, testDeps{
		auditor:      nil,
		domainMapper: vaultservice.NewDomainMapper(),
		identity:     nil,
		manager:      &testManager{},
		repo:         &testRepository{},
		respMapper:   vaultservice.NewRespMapper(),
		now:          testNow,
	})

	_, err := service.Find(t.Context(),
		ids.VaultID(uuid.MustParse("01993c3c-0000-7000-8000-0000000000ff")))
	require.Error(t, err)
	require.ErrorIs(t, err, errorz.VaultNotFound)
}

// The state filter chooses the query pair, and a state the domain does not
// declare is refused before any read: the repository is never asked for rows
// under a word nothing can match.
func TestListAndCountRefusesAnUndeclaredStateBeforeReading(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{}
	service := testNew(t, testDeps{
		auditor:      nil,
		domainMapper: vaultservice.NewDomainMapper(),
		identity:     nil,
		manager:      manager,
		repo:         repo,
		respMapper:   vaultservice.NewRespMapper(),
		now:          testNow,
	})

	_, err := service.ListAndCount(t.Context(), vaultservice.ListDTO{
		Filter: vaultservice.Filter{States: []string{"not_a_state"}},
	})
	require.Error(t, err)
	require.ErrorIs(t, err, errorz.VaultStateInvalid)
	require.Zero(t, manager.consistentReadCalls)
	require.Zero(t, repo.selectCalls)
}
