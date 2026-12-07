package auditservice_test

import (
	"context"
	"testing"
	"time"

	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/testutil/authtest"
)

type managementFixture struct {
	*auditservice.Service

	principal auth.Principal
	configure func(auditservice.Authorizer) (*auditservice.Service, error)
}

func testNew(
	tb testing.TB,
	manager auditservice.Manager,
	repo auditservice.EventReader,
	respMapper auditservice.RespMapper,
) *managementFixture {
	tb.Helper()
	rows, principal, clock := authtest.NewRows(tb, time.Now)
	authorizer := authtest.NewAuthorizer(rows, nil, clock)
	configure := func(authorizer auditservice.Authorizer) (*auditservice.Service, error) {
		return auditservice.New(authorizer, manager, repo, respMapper)
	}
	service, err := configure(authorizer)
	if err != nil {
		tb.Fatal(err)
	}

	return &managementFixture{Service: service, principal: principal, configure: configure}
}

func (f *managementFixture) ListAndCount(
	ctx context.Context,
	dto auditservice.ListDTO,
) (auditservice.ListAndCountResp, error) {
	return f.Service.ListAndCount(ctx, f.principal, dto)
}
