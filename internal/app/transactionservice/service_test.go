package transactionservice_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

func TestFindTurnsAMissingTransactionIntoTheNotFoundSentinel(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{}
	service := testNew(t, testDeps{
		auditor:      nil,
		domainMapper: transactionservice.NewDomainMapper(),
		identity:     nil,
		manager:      manager,
		repo:         repo,
		respMapper:   transactionservice.NewRespMapper(),
		now:          testNow,
	})

	_, err := service.Find(t.Context(), ids.IntentID(uuid.Must(uuid.NewV7())))
	require.ErrorIs(t, err, errorz.TransactionNotFound,
		"an absent transaction answered a nil the transport would have to re-interpret")
}

func TestListAndCountValidatesPaginationBeforeTransactionRepositoryWork(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{}
	service := testNew(t, testDeps{
		auditor:      nil,
		domainMapper: transactionservice.NewDomainMapper(),
		identity:     nil,
		manager:      manager,
		repo:         repo,
		respMapper:   transactionservice.NewRespMapper(),
		now:          testNow,
	})

	_, err := service.ListAndCount(t.Context(), transactionservice.ListDTO{
		Pagination: transactionservice.Pagination{SortBy: "-"},
	})
	require.Error(t, err)
	require.ErrorIs(t, err, errorz.TransactionSortInvalid)
	require.Zero(t, manager.consistentReadCalls)
	require.Zero(t, repo.selectCalls)
}

func TestListAndCountReturnsValidatedPagerMetadata(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{total: 7}
	service := testNew(t, testDeps{
		auditor:      nil,
		domainMapper: transactionservice.NewDomainMapper(),
		identity:     nil,
		manager:      manager,
		repo:         repo,
		respMapper:   transactionservice.NewRespMapper(),
		now:          testNow,
	})

	result, err := service.ListAndCount(t.Context(), transactionservice.ListDTO{
		Pagination: transactionservice.Pagination{SortBy: "-state", Limit: 5, Page: 2},
	})
	require.NoError(t, err)
	require.Equal(t, int64(7), result.Pager.Total)
	require.Equal(t, int64(5), result.Pager.Limit)
	require.Equal(t, int64(2), result.Pager.Page)
	require.Equal(t, "state", result.Pager.OrderBy)
	require.True(t, result.Pager.Desc)
	require.Equal(t, uint64(5), repo.pager.Offset())
}
