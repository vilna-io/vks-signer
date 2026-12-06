package vaultservice_test

import (
	"context"
	"testing"

	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/testutil/authfixture"
)

type managementFixture struct {
	*vaultservice.Service

	principal auth.Principal
	configure func(vaultservice.Authorizer) (*vaultservice.Service, error)
}

func testNew(tb testing.TB,
	auditor vaultservice.AuditAppender,
	domainMapper vaultservice.DomainMapper,
	identity vaultservice.Identity,
	manager vaultservice.Manager,
	repo vaultservice.Repository,
	respMapper vaultservice.RespMapper,
	now vaultservice.Clock,
) *managementFixture {
	tb.Helper()
	configuredAuditor := auditor
	if configuredAuditor == nil {
		configuredAuditor = &testAuditor{}
	}
	rows, principal, clock := authfixture.NewRows(tb, now)
	authorizer := authservice.New(rows, nil, nil, nil, nil, ids.SignerID{}, clock, authservice.Config{})
	configure := func(authorizer vaultservice.Authorizer) (*vaultservice.Service, error) {
		return vaultservice.NewAuthenticated(
			authorizer,
			configuredAuditor,
			domainMapper,
			identity,
			manager,
			repo,
			respMapper,
			now,
		)
	}
	service, err := configure(authorizer)
	if err != nil {
		tb.Fatal(err)
	}

	return &managementFixture{Service: service, principal: principal, configure: configure}
}

func (f *managementFixture) Find(ctx context.Context, vaultID ids.VaultID) (vaultservice.FindResp, error) {
	return f.Service.Find(ctx, f.principal, vaultID)
}

func (f *managementFixture) ListAndCount(
	ctx context.Context,
	dto vaultservice.ListDTO,
) (vaultservice.ListAndCountResp, error) {
	return f.Service.ListAndCount(ctx, f.principal, dto)
}

func (f *managementFixture) Decide(ctx context.Context, dto vaultservice.DecideDTO) (vaultservice.DecideResp, error) {
	return f.DecideAuthenticated(ctx, f.principal, dto)
}

func (f *managementFixture) withAuthorizer(a vaultservice.Authorizer) (*vaultservice.Service, error) {
	return f.configure(a)
}
