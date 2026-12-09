package pairingservice_test

import (
	"context"
	"testing"
	"time"

	"github.com/vilna-io/vks-signer/internal/app/pairingservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/testutil/authtest"
)

// auditing is the chain as the tests use it: the plain append and the
// attributed append.
type auditing interface {
	pairingservice.AuditAppender
	pairingservice.HumanAuditAppender
}

type managementFixture struct {
	*pairingservice.Service

	principal auth.Principal
	configure func(pairingservice.Authorizer) (*pairingservice.Service, error)
}

// testDeps names the dependencies a test hands the service under test.
type testDeps struct {
	attempt    *pairingservice.Attempt
	auditor    auditing
	enrollment pairingservice.Enrollment
	identity   pairingservice.Identity
	manager    pairingservice.Manager
	repo       pairingservice.HubPairingRepository
	respMapper pairingservice.RespMapper
	signerRow  pairingservice.SignerRow
	ttl        time.Duration
	now        func() time.Time
}

func testNew(tb testing.TB, deps testDeps) *managementFixture {
	tb.Helper()
	attempt, auditor, enrollment, identity, manager, repo, respMapper, ttl, now := deps.attempt, deps.auditor, deps.enrollment, deps.identity, deps.manager, deps.repo, deps.respMapper, deps.ttl, deps.now
	signerRow := deps.signerRow
	if signerRow == nil {
		signerRow = namedSigner{}
	}
	rows, principal, clock := authtest.NewRows(tb, now)
	authorizer := authtest.NewAuthorizer(rows, nil, clock)
	configure := func(authorizer pairingservice.Authorizer) (*pairingservice.Service, error) {
		return pairingservice.New(pairingservice.Params{
			Authorizer:   authorizer,
			Attempt:      attempt,
			Auditor:      auditor,
			HumanAuditor: auditor,
			Enrollment:   enrollment,
			Identity:     identity,
			Manager:      manager,
			Repo:         repo,
			RespMapper:   respMapper,
			SignerRow:    signerRow,
			TTL:          ttl,
			Now:          now,
		})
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

// namedSigner is the settings row of a signer that has been named, which is the
// state every pairing exchange starts from unless a test says otherwise.
type namedSigner struct{}

func (namedSigner) Get(context.Context) (*domainsettings.Settings, bool, error) {
	return &domainsettings.Settings{}, true, nil
}
