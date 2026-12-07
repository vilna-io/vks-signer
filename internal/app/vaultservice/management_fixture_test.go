package vaultservice_test

import (
	"context"
	"testing"
	"time"

	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/testutil/authtest"
)

// auditing is the chain as the tests use it: the plain append the
// announcements make and the attributed append a decision makes.
type auditing interface {
	vaultservice.AuditAppender
	vaultservice.HumanAuditAppender
}

// repository is the vaults table as the tests use it: the management reads and
// the announcement ingress's insert and hash lookup.
type repository interface {
	vaultservice.Repository
	vaultservice.AnnouncementRepository
}

type managementFixture struct {
	*vaultservice.Service

	announcements *vaultservice.Announcements
	principal     auth.Principal
	configure     func(vaultservice.Authorizer) (*vaultservice.Service, error)
}

// testDeps names the dependencies a test hands the service under test.
type testDeps struct {
	auditor      auditing
	domainMapper vaultservice.DomainMapper
	identity     vaultservice.Identity
	manager      vaultservice.Manager
	repo         repository
	respMapper   vaultservice.RespMapper
	now          func() time.Time
}

func testNew(tb testing.TB, deps testDeps) *managementFixture {
	tb.Helper()
	auditor, domainMapper, identity, manager, repo, respMapper, now := deps.auditor, deps.domainMapper, deps.identity, deps.manager, deps.repo, deps.respMapper, deps.now
	configuredAuditor := auditor
	if configuredAuditor == nil {
		configuredAuditor = &testAuditor{}
	}
	rows, principal, clock := authtest.NewRows(tb, now)
	authorizer := authtest.NewAuthorizer(rows, nil, clock)
	configure := func(authorizer vaultservice.Authorizer) (*vaultservice.Service, error) {
		return vaultservice.New(vaultservice.Params{
			Authorizer:   authorizer,
			Auditor:      configuredAuditor,
			DomainMapper: domainMapper,
			Identity:     identity,
			Manager:      manager,
			Repo:         repo,
			RespMapper:   respMapper,
			Now:          now,
		})
	}
	service, err := configure(authorizer)
	if err != nil {
		tb.Fatal(err)
	}

	return &managementFixture{
		Service:       service,
		announcements: vaultservice.NewAnnouncements(manager, repo, configuredAuditor, identity, now),
		principal:     principal,
		configure:     configure,
	}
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
