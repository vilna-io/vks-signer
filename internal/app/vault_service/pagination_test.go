package vault_service_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	vaultservice "github.com/vilna-io/vks-signer/internal/app/vault_service"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/pkg/gokit/paging"
)

func TestVaultPaginationBuild(t *testing.T) {
	t.Parallel()

	defaults, err := (vaultservice.Pagination{}).Build()
	require.NoError(t, err)
	require.Equal(t, uint64(30), defaults.Limit())
	require.Equal(t, uint64(1), defaults.Page())
	require.Equal(t, vault.OrderByReceivedAt, defaults.OrderBy())
	require.True(t, defaults.OrderDesc())

	for _, orderBy := range vault.OrderByValues() {
		for _, direction := range []struct {
			prefix string
			desc   bool
		}{{}, {prefix: "-", desc: true}} {
			pager, buildErr := (vaultservice.Pagination{
				SortBy: paging.SortField(direction.prefix + orderBy.String()), Limit: 101, Page: -1,
			}).Build()
			require.NoError(t, buildErr)
			require.Equal(t, orderBy, pager.OrderBy())
			require.Equal(t, direction.desc, pager.OrderDesc())
			require.Equal(t, uint64(100), pager.Limit())
			require.Equal(t, uint64(1), pager.Page())
		}
	}

	for _, invalid := range []paging.SortField{"raw_sql", "-"} {
		_, err = (vaultservice.Pagination{SortBy: invalid}).Build()
		require.Error(t, err)
		require.ErrorIs(t, err, errorz.VaultSortInvalid)
		require.NotErrorIs(t, err, paging.ErrInvalidOrderBy)
	}
}
