package settingsservice_test

import (
	"context"
	"testing"
	"time"

	"github.com/gokern/null"

	"github.com/vilna-io/vks-signer/internal/app/settingsservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/testutil/authtest"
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
	now func() time.Time,
) *managementFixture {
	tb.Helper()
	configuredManager := manager
	if configuredManager == nil {
		configuredManager = unitManager{}
	}
	rows, principal, clock := authtest.NewRows(tb, now)
	authorizer := authtest.NewAuthorizer(rows, nil, clock)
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

func (f *managementFixture) SetName(ctx context.Context, name string) (settingsservice.UpdateResp, error) {
	return f.Update(ctx, f.principal, settingsservice.UpdateDTO{Name: null.From(name), MaxAccounts: null.Null[int]{}})
}

func (f *managementFixture) SetMaxAccounts(ctx context.Context, value int) (settingsservice.UpdateResp, error) {
	return f.Update(
		ctx,
		f.principal,
		settingsservice.UpdateDTO{Name: null.Null[string]{}, MaxAccounts: null.From(value)},
	)
}

func (unitManager) Do(ctx context.Context, fn func(context.Context) error) error { return fn(ctx) }

func (f *managementFixture) withAuthorizer(a settingsservice.Authorizer) (*settingsservice.Service, error) {
	return f.configure(a)
}
