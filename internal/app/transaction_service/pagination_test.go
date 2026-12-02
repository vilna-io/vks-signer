package transaction_service_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	transactionservice "github.com/vilna-io/vks-signer/internal/app/transaction_service"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/pkg/gokit/paging"
)

func TestTransactionPaginationBuild(t *testing.T) {
	t.Parallel()

	defaults, err := (transactionservice.Pagination{}).Build()
	require.NoError(t, err)
	require.Equal(t, uint64(30), defaults.Limit())
	require.Equal(t, uint64(1), defaults.Page())
	require.Equal(t, transactiondomain.OrderByReceivedAt, defaults.OrderBy())
	require.True(t, defaults.OrderDesc())

	for _, orderBy := range transactiondomain.OrderByValues() {
		for _, prefix := range []string{"", "-"} {
			pager, buildErr := (transactionservice.Pagination{
				SortBy: paging.SortField(prefix + orderBy.String()),
			}).Build()
			require.NoError(t, buildErr)
			require.Equal(t, orderBy, pager.OrderBy())
			require.Equal(t, prefix == "-", pager.OrderDesc())
		}
	}

	for _, invalid := range []paging.SortField{"raw_sql", "-"} {
		_, err = (transactionservice.Pagination{SortBy: invalid}).Build()
		require.Error(t, err)
		require.ErrorIs(t, err, errorz.TransactionSortInvalid)
		require.NotErrorIs(t, err, paging.ErrInvalidOrderBy)
	}
}
