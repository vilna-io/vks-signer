package accountservice_test

import (
	"context"
	"testing"
	"time"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/testutil/authtest"
)

type managementFixture struct {
	*accountservice.Service

	principal auth.Principal
	configure func(accountservice.Authorizer) (*accountservice.Service, error)
}

// managementDependencies are what the management service reads from.
type managementDependencies struct {
	Manager    accountservice.Manager
	Accounts   accountservice.AccountReader
	RespMapper accountservice.RespMapper
	Now        func() time.Time
}

func testNew(tb testing.TB, deps managementDependencies) *managementFixture {
	tb.Helper()
	rows, principal, clock := authtest.NewRows(tb, deps.Now)
	authorizer := authtest.NewAuthorizer(rows, nil, clock)
	configure := func(authorizer accountservice.Authorizer) (*accountservice.Service, error) {
		return accountservice.New(authorizer, deps.Manager, deps.Accounts, deps.RespMapper)
	}
	service, err := configure(authorizer)
	if err != nil {
		tb.Fatal(err)
	}

	return &managementFixture{Service: service, principal: principal, configure: configure}
}

func (f *managementFixture) Find(ctx context.Context, accountID ids.AccountID) (accountservice.FindResp, error) {
	return f.Service.Find(ctx, f.principal, accountID)
}

func (f *managementFixture) ListAndCount(
	ctx context.Context,
	dto accountservice.ListDTO,
) (accountservice.ListAndCountResp, error) {
	return f.Service.ListAndCount(ctx, f.principal, dto)
}
