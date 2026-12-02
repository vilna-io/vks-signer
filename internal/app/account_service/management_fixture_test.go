package account_service_test

import (
	"context"
	"testing"

	accountservice "github.com/vilna-io/vks-signer/internal/app/account_service"
	"github.com/vilna-io/vks-signer/internal/app/auth_service"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/testutil/authfixture"
)

type managementFixture struct {
	*accountservice.Service

	principal auth.Principal
	configure func(accountservice.Authorizer) (*accountservice.Service, error)
}

func testNew(tb testing.TB, deps accountservice.Dependencies) *managementFixture {
	tb.Helper()
	rows, principal, clock := authfixture.NewRows(tb, deps.Now)
	authorizer := auth_service.New(rows, nil, nil, nil, nil, ids.SignerID{}, clock, auth_service.Config{})
	configure := func(authorizer accountservice.Authorizer) (*accountservice.Service, error) {
		return accountservice.NewAuthenticated(authorizer, deps)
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
