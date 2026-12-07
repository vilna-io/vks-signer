package transactionservice_test

import (
	"context"
	"testing"
	"time"

	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/testutil/authtest"
)

// auditing is the chain as the tests use it: the plain append the
// announcements make and the attributed append a decision makes.
type auditing interface {
	transactionservice.AuditAppender
	transactionservice.HumanAuditAppender
}

type managementFixture struct {
	*transactionservice.Service

	principal auth.Principal
	configure func(transactionservice.Authorizer) (*transactionservice.Service, error)
}

// testDeps names the dependencies a test hands the service under test.
type testDeps struct {
	auditor      auditing
	domainMapper transactionservice.DomainMapper
	identity     transactionservice.Identity
	manager      transactionservice.Manager
	repo         transactionservice.Repository
	respMapper   transactionservice.RespMapper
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
	configure := func(authorizer transactionservice.Authorizer) (*transactionservice.Service, error) {
		return transactionservice.New(transactionservice.Params{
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
