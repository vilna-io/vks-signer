package audit_service_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	auditservice "github.com/vilna-io/vks-signer/internal/app/audit_service"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/pkg/gokit/paging"
)

func TestAuditPaginationBuild(t *testing.T) {
	t.Parallel()

	defaults, err := (auditservice.Pagination{}).Build()
	require.NoError(t, err)
	require.Equal(t, uint64(30), defaults.Limit())
	require.Equal(t, uint64(1), defaults.Page())
	require.Equal(t, audit.OrderByCreatedAt, defaults.OrderBy())
	require.True(t, defaults.OrderDesc())

	for _, orderBy := range audit.OrderByValues() {
		for _, prefix := range []string{"", "-"} {
			pager, buildErr := (auditservice.Pagination{SortBy: paging.SortField(prefix + orderBy.String())}).Build()
			require.NoError(t, buildErr)
			require.Equal(t, orderBy, pager.OrderBy())
			require.Equal(t, prefix == "-", pager.OrderDesc())
		}
	}

	for _, invalid := range []paging.SortField{"raw_sql", "-"} {
		_, err = (auditservice.Pagination{SortBy: invalid}).Build()
		require.Error(t, err)
		require.ErrorIs(t, err, errorz.AuditSortInvalid)
		require.NotErrorIs(t, err, paging.ErrInvalidOrderBy)
	}
}
