package account_service_test

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	accountservice "github.com/vilna-io/vks-signer/internal/app/account_service"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/testutil/factories/fake_account"
	"github.com/vilna-io/vks-signer/pkg/gokit/paging"
)

func TestListAndCountValidatesAccountPaginationBeforeManager(t *testing.T) {
	t.Parallel()

	manager := &accountListTestManager{}
	repo := &accountListTestRepository{}
	service := testNew(t, accountservice.Dependencies{
		Manager: manager, Accounts: repo, RespMapper: accountservice.NewRespMapper(),
	})

	_, err := service.ListAndCount(t.Context(), accountservice.ListDTO{
		Pagination: accountservice.Pagination{SortBy: "-"},
	})
	require.Error(t, err)
	require.ErrorIs(t, err, errorz.AccountSortInvalid)
	require.Zero(t, manager.calls)
	require.Zero(t, repo.calls)
}

// Find turns absence into the public NotFound sentinel rather than a nil the
// caller has to re-interpret: the operation named
// a row and demanded it.
func TestFindReportsAnUnknownAccountAsTheNotFoundSentinel(t *testing.T) {
	t.Parallel()

	service := testNew(t, accountservice.Dependencies{
		Manager:    &accountListTestManager{},
		Accounts:   &accountListTestRepository{absent: true},
		RespMapper: accountservice.NewRespMapper(),
	})

	_, err := service.Find(t.Context(),
		ids.AccountIDFromUUID(uuid.MustParse("01993c3c-0000-7000-8000-0000000000ff")))
	require.Error(t, err)
	require.ErrorIs(t, err, errorz.AccountNotFound)
}

type accountListTestManager struct{ calls int }

func (*accountListTestManager) Do(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}

func (m *accountListTestManager) DoConsistentRead(ctx context.Context, fn func(context.Context) error) error {
	m.calls++

	return fn(ctx)
}

type accountListTestRepository struct {
	calls int
	// absent makes the by-id read answer the repository's own (nil, nil) for
	// a row that does not exist, which is what Find has to translate.
	absent bool
}

func (*accountListTestRepository) Create(
	context.Context, *account.Account, *account.Epoch,
) (bool, error) {
	panic("listing admits nothing")
}

func (r *accountListTestRepository) GetByAccountID(
	context.Context, ids.AccountID,
) (*account.Account, error) {
	if r.absent {
		//nolint:nilnil // the repository contract represents a missing row as (nil, nil).
		return nil, nil
	}

	// A factory row, not a zero value: what this double answers is a real
	// provisioning account, the only shape the contract lets a repository
	// answer with.
	return fake_account.Account(), nil
}

func (*accountListTestRepository) GetLockByAccountID(
	context.Context, ids.AccountID,
) (*account.Account, error) {
	panic("listing locks nothing")
}

func (*accountListTestRepository) UpdateProjection(context.Context, *account.Account) (int64, error) {
	panic("listing writes nothing")
}

func (r *accountListTestRepository) SelectAll(context.Context, paging.PagerSQL) ([]*account.Account, error) {
	r.calls++

	return nil, nil
}

func (*accountListTestRepository) Count(context.Context) (int64, error) { return 0, nil }

func (*accountListTestRepository) CountNonterminal(context.Context) (int64, error) {
	panic("listing admits nothing")
}

func (*accountListTestRepository) CountUnfinishedByVault(
	context.Context, ids.VaultID,
) (int64, error) {
	panic("listing admits nothing")
}
