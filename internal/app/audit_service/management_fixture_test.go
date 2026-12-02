package audit_service_test

import (
	"context"
	"testing"
	"time"

	auditservice "github.com/vilna-io/vks-signer/internal/app/audit_service"
	"github.com/vilna-io/vks-signer/internal/app/auth_service"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/testutil/authfixture"
)

type managementFixture struct {
	*auditservice.Service

	principal auth.Principal
	configure func(auditservice.Authorizer) (*auditservice.Service, error)
}

func testNew(
	tb testing.TB,
	manager auditservice.Manager,
	repo auditservice.Repository,
	identity auditservice.Identity,
	respMapper auditservice.RespMapper,
) *managementFixture {
	tb.Helper()
	rows, principal, clock := authfixture.NewRows(tb, time.Now)
	authorizer := auth_service.New(rows, nil, nil, nil, nil, ids.SignerID{}, clock, auth_service.Config{})
	configure := func(authorizer auditservice.Authorizer) (*auditservice.Service, error) {
		return auditservice.NewAuthenticated(authorizer, manager, repo, identity, respMapper)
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
