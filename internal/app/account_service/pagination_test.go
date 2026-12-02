package account_service_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	accountservice "github.com/vilna-io/vks-signer/internal/app/account_service"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/pkg/gokit/paging"
)

func TestAccountPaginationBuild(t *testing.T) {
	t.Parallel()

	defaults, err := (accountservice.Pagination{}).Build()
	require.NoError(t, err)
	require.Equal(t, uint64(30), defaults.Limit())
	require.Equal(t, uint64(1), defaults.Page())
	require.Equal(t, account.OrderByCreatedAt, defaults.OrderBy())
	require.True(t, defaults.OrderDesc())

	for _, orderBy := range account.OrderByValues() {
		for _, prefix := range []string{"", "-"} {
			pager, buildErr := (accountservice.Pagination{SortBy: paging.SortField(prefix + orderBy.String())}).Build()
			require.NoError(t, buildErr)
			require.Equal(t, orderBy, pager.OrderBy())
			require.Equal(t, prefix == "-", pager.OrderDesc())
		}
	}

	for _, invalid := range []paging.SortField{"raw_sql", "-"} {
		_, err = (accountservice.Pagination{SortBy: invalid}).Build()
		require.Error(t, err)
		require.ErrorIs(t, err, errorz.AccountSortInvalid)
		require.NotErrorIs(t, err, paging.ErrInvalidOrderBy)
	}
}
