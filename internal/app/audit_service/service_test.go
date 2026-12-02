package audit_service_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	auditservice "github.com/vilna-io/vks-signer/internal/app/audit_service"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/pkg/gokit/paging"
)

func TestListAndCountValidatesAuditPaginationBeforeManager(t *testing.T) {
	t.Parallel()

	manager := &auditListTestManager{}
	repo := &auditListTestRepository{}
	service := testNew(t, manager, repo, &appendIdentity{}, auditservice.NewRespMapper())

	_, err := service.ListAndCount(t.Context(), auditservice.ListDTO{Pagination: auditservice.Pagination{SortBy: "-"}})
	require.Error(t, err)
	require.ErrorIs(t, err, errorz.AuditSortInvalid)
	require.Zero(t, manager.calls)
	require.Zero(t, repo.calls)
}

type auditListTestManager struct{ calls int }

func (m *auditListTestManager) DoConsistentRead(ctx context.Context, fn func(context.Context) error) error {
	m.calls++

	return fn(ctx)
}

type auditListTestRepository struct{ calls int }

func (*auditListTestRepository) LockChain(context.Context) error { return nil }

func (*auditListTestRepository) Insert(context.Context, *audit.Event) error { return nil }

func (*auditListTestRepository) GetLatestBySignerID(
	context.Context, ids.SignerID,
) (*audit.Event, error) {
	//nolint:nilnil // the repository contract represents an empty chain as (nil, nil).
	return nil, nil
}
func (*auditListTestRepository) GetLatestByAccountID(
	context.Context, ids.AccountID,
) (*audit.Event, error) {
	//nolint:nilnil // the repository contract represents no account event as (nil, nil).
	return nil, nil
}
func (r *auditListTestRepository) SelectAll(context.Context, paging.PagerSQL) ([]*audit.Event, error) {
	r.calls++

	return nil, nil
}
func (*auditListTestRepository) Count(context.Context) (int64, error) { return 0, nil }

func (*auditListTestManager) Do(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}
