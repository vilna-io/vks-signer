package vaultservice_test

import (
	"context"
	"testing"
	"time"

	"github.com/gokern/paging"

	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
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

// testDeps names the dependencies a test hands the service under test. A
// test that names no invitation store reads invitations and memories off
// repo (repoInvitations), and one that names no accounts holds none.
type testDeps struct {
	auditor      auditing
	domainMapper vaultservice.DomainMapper
	identity     vaultservice.Identity
	manager      vaultservice.Manager
	repo         repository
	invitations  vaultservice.InvitationStore
	accounts     vaultservice.VaultAccounts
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
	invitations, accounts := deps.invitations, deps.accounts
	if invitations == nil {
		invitations = repoInvitations{repo: repo}
	}
	if accounts == nil {
		accounts = noAccounts{}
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
			Invitations:  invitations,
			Accounts:     accounts,
			BackupFacts:  noAccounts{},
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

// repoInvitations reads the invitation list and the node's memory of a vault
// off the vaults table alone: a vault's memory is its row and its first
// version, and the list holds the invitation to each first version.
type repoInvitations struct {
	repo repository
}

func (r repoInvitations) LoadMemory(ctx context.Context, vaultID ids.VaultID) (vault.Memory, error) {
	value, found, err := r.repo.GetByVaultID(ctx, vaultID)
	if err != nil || !found {
		return vault.Memory{}, err
	}

	memory := vault.Memory{Vault: value}
	if zero, onChain := vault.VersionZero(value); onChain {
		memory.Chain = []vault.Version{zero}
	}

	return memory, nil
}

func (r repoInvitations) SelectInvitations(
	ctx context.Context, _ paging.PagerSQL, query vault.InvitationQuery,
) ([]vault.InvitationRow, error) {
	id, named := query.InvitationID.Get()
	if !named {
		return nil, nil
	}

	value, found, err := r.repo.GetByVaultID(ctx, ids.VaultID(id))
	if err != nil || !found || value.VaultID != ids.VaultID(id) {
		return nil, err
	}

	state := vault.ShownState(value.State)
	if value.State == vault.StateInvited {
		state = vault.ShownStatePending
	}

	// A vault the node joins through a later version is no invitation.
	if value.State == vault.StateJoining || value.State == vault.StateJoined {
		return nil, nil
	}

	return []vault.InvitationRow{{
		InvitationID: id, Kind: vault.InvitationKindVault, VaultID: value.VaultID, VaultHash: value.VaultHash,
		Sequence: 0, ShownState: state, ReceivedAt: value.ReceivedAt, ExpiresAt: value.ExpiresAt,
	}}, nil
}

func (repoInvitations) CountInvitations(context.Context, vault.InvitationQuery) (int64, error) {
	return 0, nil
}

// GetInvitation reads the invitation to a first version off its vault row:
// a vault the node joins through a later version is no invitation.
func (r repoInvitations) GetInvitation(ctx context.Context, id ids.InvitationID) (vault.Invitation, bool, error) {
	value, found, err := r.repo.GetByVaultID(ctx, ids.VaultID(id))
	if err != nil || !found || value.State == vault.StateJoining || value.State == vault.StateJoined {
		return vault.Invitation{}, false, err
	}

	return vault.Invitation{
		InvitationID: id, VaultID: value.VaultID, VaultHash: value.VaultHash, Kind: vault.InvitationKindVault,
		ExpiresAt: value.ExpiresAt, ReceivedAt: value.ReceivedAt,
	}, true, nil
}

// SetManagerDecision, SetRevocation, InsertRemovalRecord and AddKnown are
// never reached: these tests hold no later version.
func (repoInvitations) SetManagerDecision(context.Context, vault.Invitation) (int64, error) {
	return 0, errTestDouble
}

func (repoInvitations) SetRevocation(context.Context, vault.Invitation) (int64, error) {
	return 0, errTestDouble
}

func (repoInvitations) InsertRemovalRecord(context.Context, ids.VaultID, vault.RemovalRecord) (bool, error) {
	return false, errTestDouble
}

func (repoInvitations) AddKnown(context.Context, ids.VaultID, []vault.KnownParticipant, time.Time) error {
	return errTestDouble
}

// noAccounts is a node that holds no account and confirmed no backup round.
type noAccounts struct{}

func (noAccounts) SelectByVaultID(context.Context, ids.VaultID) ([]*account.Account, error) {
	return nil, nil
}

func (noAccounts) ConfirmedRounds(context.Context, ids.VaultID) ([]backup.ConfirmedRound, error) {
	return nil, nil
}

func (noAccounts) HeldIssues(context.Context, ids.VaultID, ids.SignerID) (backup.HeldIssues, error) {
	return backup.HeldIssues{}, nil
}
