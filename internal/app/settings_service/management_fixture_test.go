package settings_service_test

import (
	"context"
	"testing"

	"github.com/vilna-io/vks-signer/internal/app/auth_service"
	settingsservice "github.com/vilna-io/vks-signer/internal/app/settings_service"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/testutil/authfixture"
)

type managementFixture struct {
	*settingsservice.Service

	principal auth.Principal
	configure func(settingsservice.Authorizer) (*settingsservice.Service, error)
}

type unitManager struct{}

func testNew(
	tb testing.TB,
	manager settingsservice.Manager,
	repo settingsservice.SettingsRepository,
	respMapper settingsservice.RespMapper,
	now settingsservice.Clock,
) *managementFixture {
	tb.Helper()
	configuredManager := manager
	if configuredManager == nil {
		configuredManager = unitManager{}
	}
	rows, principal, clock := authfixture.NewRows(tb, now)
	authorizer := auth_service.New(rows, nil, nil, nil, nil, ids.SignerID{}, clock, auth_service.Config{})
	configure := func(authorizer settingsservice.Authorizer) (*settingsservice.Service, error) {
		return settingsservice.New(authorizer, configuredManager, repo, respMapper, now)
	}
	service, err := configure(authorizer)
	if err != nil {
		tb.Fatal(err)
	}

	return &managementFixture{Service: service, principal: principal, configure: configure}
}

func (f *managementFixture) Get(ctx context.Context) (settingsservice.GetResp, error) {
	return f.Service.Get(ctx, f.principal)
}

func (f *managementFixture) SetName(ctx context.Context, name string) (settingsservice.SetNameResp, error) {
	return f.SetNameAuthenticated(ctx, f.principal, name)
}

func (f *managementFixture) SetMaxAccounts(ctx context.Context, value int) (settingsservice.SetMaxAccountsResp, error) {
	return f.SetMaxAccountsAuthenticated(ctx, f.principal, value)
}

func (unitManager) Do(ctx context.Context, fn func(context.Context) error) error { return fn(ctx) }

func (f *managementFixture) withAuthorizer(a settingsservice.Authorizer) (*settingsservice.Service, error) {
	return f.configure(a)
}
