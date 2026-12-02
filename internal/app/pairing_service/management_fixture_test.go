package pairing_service_test

import (
	"context"
	"testing"
	"time"

	"github.com/vilna-io/vks-signer/internal/app/auth_service"
	pairingservice "github.com/vilna-io/vks-signer/internal/app/pairing_service"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/testutil/authfixture"
)

type managementFixture struct {
	*pairingservice.Service

	principal auth.Principal
	configure func(pairingservice.Authorizer) (*pairingservice.Service, error)
}

func testNew(tb testing.TB,
	attempt *pairingservice.Attempt,
	auditor pairingservice.AuditAppender,
	enrollment pairingservice.Enrollment,
	identity pairingservice.Identity,
	manager pairingservice.Manager,
	repo pairingservice.HubPairingRepository,
	respMapper pairingservice.RespMapper,
	ttl time.Duration,
	now pairingservice.Clock,
) *managementFixture {
	tb.Helper()
	rows, principal, clock := authfixture.NewRows(tb, now)
	authorizer := auth_service.New(rows, nil, nil, nil, nil, ids.SignerID{}, clock, auth_service.Config{})
	configure := func(authorizer pairingservice.Authorizer) (*pairingservice.Service, error) {
		return pairingservice.New(
			authorizer,
			attempt,
			auditor,
			enrollment,
			identity,
			manager,
			repo,
			respMapper,
			ttl,
			now,
		)
	}
	service, err := configure(authorizer)
	if err != nil {
		tb.Fatal(err)
	}

	return &managementFixture{Service: service, principal: principal, configure: configure}
}

func (f *managementFixture) Get(ctx context.Context) (pairingservice.GetResp, error) {
	return f.Service.Get(ctx, f.principal)
}

func (f *managementFixture) Begin(ctx context.Context, token string) (pairingservice.BeginResp, error) {
	return f.BeginAuthenticated(ctx, f.principal, token)
}

func (f *managementFixture) Confirm(ctx context.Context) (pairingservice.ConfirmResp, error) {
	return f.ConfirmAuthenticated(ctx, f.principal)
}

func (f *managementFixture) Cancel() {
	err := f.CancelAuthenticated(context.Background(), f.principal)
	if err != nil {
		panic(err)
	}
}

func (f *managementFixture) Pending() pairingservice.PendingResp {
	value, err := f.Service.Pending(context.Background(), f.principal)
	if err != nil {
		panic(err)
	}

	return value
}

func (f *managementFixture) withAuthorizer(a pairingservice.Authorizer) (*pairingservice.Service, error) {
	return f.configure(a)
}
