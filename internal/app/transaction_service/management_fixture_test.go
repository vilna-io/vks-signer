package transaction_service_test

import (
	"context"
	"testing"

	"github.com/vilna-io/vks-signer/internal/app/auth_service"
	transactionservice "github.com/vilna-io/vks-signer/internal/app/transaction_service"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/testutil/authfixture"
)

type managementFixture struct {
	*transactionservice.Service

	principal auth.Principal
	configure func(transactionservice.Authorizer) (*transactionservice.Service, error)
}

func testNew(tb testing.TB,
	auditor transactionservice.AuditAppender,
	domainMapper transactionservice.DomainMapper,
	identity transactionservice.Identity,
	manager transactionservice.Manager,
	repo transactionservice.Repository,
	respMapper transactionservice.RespMapper,
	now transactionservice.Clock,
) *managementFixture {
	tb.Helper()
	configuredAuditor := auditor
	if configuredAuditor == nil {
		configuredAuditor = &testAuditor{}
	}
	rows, principal, clock := authfixture.NewRows(tb, now)
	authorizer := auth_service.New(rows, nil, nil, nil, nil, ids.SignerID{}, clock, auth_service.Config{})
	configure := func(authorizer transactionservice.Authorizer) (*transactionservice.Service, error) {
		return transactionservice.NewAuthenticated(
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

func (f *managementFixture) Find(ctx context.Context, intentID ids.IntentID) (transactionservice.FindResp, error) {
	return f.Service.Find(ctx, f.principal, intentID)
}

func (f *managementFixture) ListAndCount(
	ctx context.Context,
	dto transactionservice.ListDTO,
) (transactionservice.ListAndCountResp, error) {
	return f.Service.ListAndCount(ctx, f.principal, dto)
}

func (f *managementFixture) Decide(
	ctx context.Context,
	dto transactionservice.DecideDTO,
) (transactionservice.DecideResp, error) {
	return f.DecideAuthenticated(ctx, f.principal, dto)
}

func (f *managementFixture) withAuthorizer(a transactionservice.Authorizer) (*transactionservice.Service, error) {
	return f.configure(a)
}
