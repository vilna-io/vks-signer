package vaultservice_test

import (
	"bytes"
	"context"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gokern/paging"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/evm"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/factories/fakeaccount"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/view"
)

// The managers' reads of invitations and vaults run against a real database
// under the API process's own role, over what the signer process stored
// under its own: every grant a read needs is the one production has.

// apiReads is the management service over the fixture's database, as the API
// process composes it, with an owner's principal.
type apiReads struct {
	service   *vaultservice.Service
	principal auth.Principal
}

// reads composes the management service under the API role. accounts, when
// set, stands in for the accounts table.
func (l *chainLive) reads(t *testing.T, accounts vaultservice.VaultAccounts) apiReads {
	t.Helper()

	return l.readsOver(t, accounts, nil)
}

// readsOver is reads with facts, when set, standing in for the backup
// tables.
func (l *chainLive) readsOver(
	t *testing.T, accounts vaultservice.VaultAccounts, facts vaultservice.BackupFacts,
) apiReads {
	t.Helper()

	return composeReads(t, readsSetup{
		dsn: l.dsn, owner: l.owner, identity: l.identity, now: func() time.Time { return l.now },
		accounts: accounts, facts: facts,
	})
}

// readsSetup is what composeReads composes the reads over: the database at
// dsn and its owner, this node's identity and clock, and, when set, what
// stands in for the accounts and the backup tables.
type readsSetup struct {
	dsn      string
	owner    postgres.Handle
	identity vaultservice.Identity
	now      func() time.Time
	accounts vaultservice.VaultAccounts
	facts    vaultservice.BackupFacts
}

// composeReads composes the management service under the API role, with an
// owner's principal.
func composeReads(t *testing.T, setup readsSetup) apiReads {
	t.Helper()

	api := apiHandle(t, setup.dsn, 2)

	accounts, facts := setup.accounts, setup.facts
	if accounts == nil {
		accounts = postgres.NewAccountRepo(api)
	}

	if facts == nil {
		facts = backuptest.StoredFacts(api)
	}

	authorizer, principal := businessPrincipal(t, setup.owner, postgres.NewManager(setup.owner), "fixture-owner")

	service, err := vaultservice.New(vaultservice.Params{
		Authorizer: authorizer, Auditor: &testAuditor{}, DomainMapper: vaultservice.NewDomainMapper(),
		Identity: setup.identity, Manager: postgres.NewManager(api), Repo: postgres.NewVaultRepo(api),
		Invitations: postgres.NewVaultVersionRepo(api), Accounts: accounts, BackupFacts: facts,
		RespMapper: vaultservice.NewRespMapper(), Now: setup.now,
	})
	require.NoError(t, err)

	return apiReads{service: service, principal: principal}
}

// failingFacts is the backup tables when one of their reads fails: the
// confirmed rounds when roundsFail is set, the held issues otherwise.
type failingFacts struct {
	roundsFail bool
}

func (f failingFacts) ConfirmedRounds(context.Context, ids.VaultID) ([]backup.ConfirmedRound, error) {
	if f.roundsFail {
		return nil, errTestDouble
	}

	return []backup.ConfirmedRound{}, nil
}

func (f failingFacts) HeldIssues(context.Context, ids.VaultID, ids.SignerID) (backup.HeldIssues, error) {
	if !f.roundsFail {
		return nil, errTestDouble
	}

	return backup.HeldIssues{}, nil
}

// apiHandle is a pool of conns connections under the API process's role.
func (l *chainLive) apiHandle(t *testing.T, conns int32) postgres.Handle {
	t.Helper()

	return apiHandle(t, l.dsn, conns)
}

// apiHandle is a pool of conns connections to the database at raw under the
// API process's role.
func apiHandle(t *testing.T, raw string, conns int32) postgres.Handle {
	t.Helper()

	dsn, err := url.Parse(raw)
	require.NoError(t, err)
	dsn.User = url.UserPassword("signer_dev_api", "signer_dev_api")

	config, err := pgxpool.ParseConfig(dsn.String())
	require.NoError(t, err)
	config.MaxConns = conns

	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	return postgres.NewHandle(pool)
}

func (r apiReads) list(t *testing.T, sort string, limit, page int, states ...string) vaultservice.ListInvitationsResp {
	t.Helper()

	resp, err := r.service.ListInvitations(t.Context(), r.principal, vaultservice.ListDTO{
		Filter:     vaultservice.Filter{States: states},
		Pagination: vaultservice.Pagination{SortBy: paging.SortField(sort), Limit: limit, Page: page},
	})
	require.NoError(t, err)

	return resp
}

func (r apiReads) invitation(t *testing.T, id ids.InvitationID) view.InvitationView {
	t.Helper()

	found, err := r.service.FindInvitation(t.Context(), r.principal, id)
	require.NoError(t, err)

	return found.Item
}

func (r apiReads) vault(t *testing.T, id ids.VaultID) view.VaultView {
	t.Helper()

	found, err := r.service.Find(t.Context(), r.principal, id)
	require.NoError(t, err)

	return found.Item
}

// invitedAt stores the invitation to a first version, received at an
// instant of its own, as the signer process stores an announced vault.
func (l *chainLive) invitedAt(t *testing.T, received time.Time) ids.VaultID {
	t.Helper()

	first := l.firstVersion(t, l.self, l.holder(t), l.holder(t))
	stored, err := vault.NewVault(vault.Params{
		VaultID: ids.VaultID(first.VaultID), Manifest: first, ExpiresAt: received.Add(2 * time.Hour),
	}, received)
	require.NoError(t, err)

	inserted, err := postgres.NewVaultRepo(l.owner).Insert(t.Context(), stored)
	require.NoError(t, err)
	require.True(t, inserted)

	return stored.VaultID
}

// invitedLaterAt stores a later version pending with its invitation,
// received at an instant of its own.
func (l *chainLive) invitedLaterAt(
	t *testing.T, manifest artifacts.VaultManifest, received time.Time,
) vault.Invitation {
	t.Helper()

	return l.invitedLaterAs(t, ids.NewInvitationID(), manifest, received)
}

// invitedLaterAs is invitedLaterAt under an invitation id of the caller's.
func (l *chainLive) invitedLaterAs(
	t *testing.T, id ids.InvitationID, manifest artifacts.VaultManifest, received time.Time,
) vault.Invitation {
	t.Helper()

	version := l.storedValue(manifest)
	version.ReceivedAt, version.StatusAt = received, received
	invitation := vault.Invitation{
		InvitationID: id, VaultID: version.VaultID, VaultHash: version.VaultHash,
		Kind: vault.InvitationKindReplacement, State: vault.InvitationStatePending,
		ExpiresAt: version.ExpiresAt, ReceivedAt: received, CreatedAt: received, UpdatedAt: received,
	}

	l.seed(t, version.VaultID, func(ctx context.Context) error {
		versions := postgres.NewVaultVersionRepo(l.owner)

		err := versions.InsertVersion(ctx, version)
		if err != nil {
			return err
		}

		return versions.InsertInvitation(ctx, invitation)
	})

	return invitation
}

func reversed[T any](values []T) []T {
	out := slices.Clone(values)
	slices.Reverse(out)

	return out
}

func listedIDs(items []view.InvitationView) []uuid.UUID {
	out := make([]uuid.UUID, 0, len(items))
	for _, item := range items {
		out = append(out, item.InvitationID)
	}

	return out
}

// The managers' list holds both kinds in one order: the invitations to
// first versions and to later versions interleave by when they arrived, a
// tie is broken by the invitation id in the direction of the sort, every
// page is cut from that one order with the total of the whole list, and the
// descending order and the deadline order hold across both kinds too.
func TestTheInvitationListSpansBothKinds(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	reads := live.reads(t, nil)
	base := live.now.Add(-3 * time.Hour)
	minute := func(minutes int) time.Time { return base.Add(time.Duration(minutes) * time.Minute) }

	member := live.memberVault(t)
	first := live.invitedAt(t, minute(1))
	later := live.invitedLaterAt(t,
		successor(t, member.first, live.now, map[uuid.UUID]chainHolder{member.b.id: live.holder(t)}), minute(2))
	tied := live.invitedAt(t, minute(3))
	tiedLater := live.invitedLaterAt(t,
		successor(t, member.first, live.now.Add(time.Second), map[uuid.UUID]chainHolder{member.c.id: live.holder(t)}),
		minute(3))
	last := live.invitedAt(t, minute(4))

	received := map[uuid.UUID]time.Time{
		first.UUID(): minute(1), later.InvitationID.UUID(): minute(2), tied.UUID(): minute(3),
		tiedLater.InvitationID.UUID(): minute(3), last.UUID(): minute(4),
		member.vaultID.UUID(): live.now.Add(-time.Minute),
	}

	want := make([]uuid.UUID, 0, len(received))
	for id := range received {
		want = append(want, id)
	}

	slices.SortFunc(want, func(a, b uuid.UUID) int {
		if order := received[a].Compare(received[b]); order != 0 {
			return order
		}

		return bytes.Compare(a[:], b[:])
	})

	var paged []uuid.UUID

	for page := 1; page <= 3; page++ {
		resp := reads.list(t, "received_at", 2, page)
		require.Len(t, resp.Items, 2, "page %d", page)
		require.Equal(t, len(want), resp.Total, "every page counts the whole list")
		paged = append(paged, listedIDs(resp.Items)...)
	}

	require.Equal(t, want, paged, "both kinds in one order, cut into pages at the same boundaries")
	require.Empty(t, reads.list(t, "received_at", 2, 4).Items)

	descending := listedIDs(reads.list(t, "-received_at", 100, 1).Items)
	require.Equal(t, want, reversed(descending), "the descending order is the ascending one reversed, ties included")
	require.Equal(t, descending, listedIDs(reads.list(t, "", 100, 1).Items), "newest first by default")

	byDeadline := reads.list(t, "expires_at", 100, 1).Items
	require.Len(t, byDeadline, len(want))
	require.True(t, slices.IsSortedFunc(byDeadline, func(a, b view.InvitationView) int {
		if order := a.ExpiresAt.Compare(b.ExpiresAt); order != 0 {
			return order
		}

		return bytes.Compare(a.InvitationID[:], b.InvitationID[:])
	}), "earliest deadline first across both kinds")
	require.Equal(t, listedIDs(byDeadline), reversed(listedIDs(reads.list(t, "-expires_at", 100, 1).Items)))

	kinds := map[uuid.UUID]string{}
	for _, item := range byDeadline {
		kinds[item.InvitationID] = item.Kind
	}

	require.Equal(t, "replacement", kinds[later.InvitationID.UUID()])
	require.Equal(t, "vault", kinds[first.UUID()])
	require.Equal(t, "vault", kinds[member.vaultID.UUID()], "a decided first version stays in the list")

	_, err := reads.service.ListInvitations(t.Context(), reads.principal, vaultservice.ListDTO{
		Pagination: vaultservice.Pagination{SortBy: "state", Limit: 0, Page: 0},
	})
	require.ErrorIs(t, err, errorz.VaultSortInvalid, "the list has no state order")
}

// The state filter is the shown state: one rule decides what a line shows,
// what the filter keeps and what the total counts. The node's own rejection
// is a rejection of this signer, with its own time; a revoked acceptance is
// withdrawn; an undecided invitation in a vault with a recorded conflict is
// one the node can no longer take, and is withdrawn too.
func TestTheStatesFilterUsesTheShownState(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	reads := live.reads(t, nil)

	member := live.memberVault(t)
	invited := live.invitedAt(t, live.now.Add(-2*time.Hour))
	open := live.invited(t,
		successor(t, member.first, live.now, map[uuid.UUID]chainHolder{member.b.id: live.holder(t)}))
	ownRejected := live.invited(t,
		successor(t, member.first, live.now.Add(time.Second), map[uuid.UUID]chainHolder{member.c.id: live.holder(t)}))
	live.nodeRejects(t, ownRejected)
	revoked := live.invited(t,
		successor(t, member.first, live.now.Add(2*time.Second), map[uuid.UUID]chainHolder{member.b.id: live.holder(t)}))
	live.managersAccept(t, revoked)
	live.managersRevoke(t, revoked)

	conflicted := live.memberVault(t)
	stuck := live.invited(t,
		successor(t, conflicted.first, live.now, map[uuid.UUID]chainHolder{conflicted.b.id: live.holder(t)}))
	live.seed(t, conflicted.vaultID, func(ctx context.Context) error {
		own := rootEntry(conflicted.first)
		other := rootEntry(live.firstVersionOf(t, conflicted.vaultID.UUID(), live.self, live.holder(t)))
		_, err := postgres.NewVaultVersionRepo(live.owner).InsertConflict(ctx, conflicted.vaultID, vault.Conflict{
			OwnVaultHash: own.Manifest.Hash(), ConflictingVaultHash: other.Manifest.Hash(),
			Own: own, Conflicting: other, RecordedAt: live.now,
		})

		return err
	})

	want := map[string][]uuid.UUID{
		"pending":   {invited.UUID(), open.InvitationID.UUID()},
		"accepted":  {member.vaultID.UUID(), conflicted.vaultID.UUID()},
		"rejected":  {ownRejected.InvitationID.UUID()},
		"withdrawn": {revoked.InvitationID.UUID(), stuck.InvitationID.UUID()},
	}

	all := reads.list(t, "received_at", 100, 1)
	require.Equal(t, 7, all.Total)

	for state, listed := range want {
		resp := reads.list(t, "received_at", 100, 1, state)
		require.ElementsMatch(t, listed, listedIDs(resp.Items), "state %s", state)
		require.Equal(t, len(listed), resp.Total, "the total of state %s", state)

		for _, item := range resp.Items {
			require.Equal(t, state, item.State, "a line the filter keeps shows the state it was kept for")
		}
	}

	both := reads.list(t, "received_at", 100, 1, "rejected", "withdrawn")
	require.Equal(t, 3, both.Total, "states are OR-ed")

	rejected := reads.invitation(t, ownRejected.InvitationID)
	require.Equal(t, "rejected", rejected.Decision, "the node's own rejection is this signer's decision")
	require.True(t, rejected.DecidedAt.Valid)
	require.False(t, rejected.RevocableFrom.Valid)

	withdrawn := reads.invitation(t, revoked.InvitationID)
	require.Equal(t, "accepted", withdrawn.Decision, "a revoked acceptance stays signed")
	require.True(t, withdrawn.RevokedAt.Valid)
	require.False(t, withdrawn.RevocableFrom.Valid, "a withdrawn version cannot be revoked")

	_, err := reads.service.ListInvitations(t.Context(), reads.principal, vaultservice.ListDTO{
		Filter: vaultservice.Filter{States: []string{"invited"}},
	})
	require.ErrorIs(t, err, errorz.RequestInvalid, "a state the list does not show is refused")
}

// A vault this node is only joining is no vault of its own: it is not read,
// listed or counted as a vault, and its id is no invitation. Its proposal is
// listed as a later version's invitation, with the lineage's last version as
// the one it follows.
func TestAJoiningVaultIsOnlyAReplacementInvitation(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	reads := live.reads(t, nil)

	path := live.joinPath(t, uuid.Must(uuid.NewV7()), live.now)
	live.sendLineage(t, path.vaultID, path.lineage...)
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, path.proposal).Handling)

	all := reads.list(t, "received_at", 100, 1)
	require.Len(t, all.Items, 1)
	require.Equal(t, 1, all.Total)

	proposal := all.Items[0]
	require.Equal(t, "replacement", proposal.Kind)
	require.Equal(t, path.vaultID.UUID(), proposal.VaultID)
	require.NotEqual(t, path.vaultID.UUID(), proposal.InvitationID)
	require.Equal(t, uint64(2), proposal.Sequence)
	require.Equal(t, path.proposal.Hash(), proposal.VaultHash)
	require.Equal(t, path.v1.Hash(), proposal.PreviousVaultHash)
	require.Equal(t, "pending", proposal.State)
	require.Equal(t, []uuid.UUID{path.w.id}, proposal.RemovedParticipants)
	require.Empty(t, proposal.AccountsLosingSigning)

	var seated view.InvitationSeatView

	for _, seat := range proposal.Seats {
		if seat.Holder.SignerID == live.self.id {
			seated = seat
		}
	}

	previous, ok := seated.PreviousHolder.Get()
	require.True(t, ok, "this node is new on its seat")
	require.Equal(t, path.w.id, previous.SignerID)

	require.Equal(t, proposal, reads.invitation(t, ids.InvitationID(proposal.InvitationID)))

	_, err := reads.service.FindInvitation(t.Context(), reads.principal, ids.InvitationID(path.vaultID))
	require.ErrorIs(t, err, errorz.InvitationNotFound, "a joining vault's id is no invitation")

	_, err = reads.service.Find(t.Context(), reads.principal, path.vaultID)
	require.ErrorIs(t, err, errorz.VaultNotFound)

	vaults, err := reads.service.ListAndCount(t.Context(), reads.principal, vaultservice.ListDTO{})
	require.NoError(t, err)
	require.Empty(t, vaults.Items)
	require.Zero(t, vaults.Total)

	_, err = reads.service.FindInvitation(t.Context(), reads.principal, ids.NewInvitationID())
	require.ErrorIs(t, err, errorz.InvitationNotFound)
}

// The vault shows where it stands now, from the node's own records: its
// current version, its seat, a later version in progress and the removal
// offers it can confirm, with the seat each one gives away.
func TestTheVaultReadShowsItsRemovalOffersAndItsOwnSeat(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	reads := live.reads(t, nil)

	member := live.memberVault(t)
	calm := reads.vault(t, member.vaultID)
	require.Equal(t, artifacts.PartyName(live.self.id), calm.OwnSeat)
	require.Equal(t, "member", calm.Membership)
	require.Equal(t, member.first.Hash(), calm.CurrentVaultHash)
	require.Zero(t, calm.Sequence)
	require.False(t, calm.ReplacementInProgress)
	require.Empty(t, calm.RemovalOffers)

	newcomer := live.holder(t)
	offer := successor(t, member.first, live.now, map[uuid.UUID]chainHolder{live.self.id: newcomer})
	live.stored(t, offer, vault.VersionStatusRemovalOffer)

	offered := reads.vault(t, member.vaultID)
	require.True(t, offered.ReplacementInProgress, "an offer is a later version in progress")
	require.Len(t, offered.RemovalOffers, 1)
	require.Equal(t, offer.Hash(), offered.RemovalOffers[0].VaultHash)
	require.Equal(t, member.first.Hash(), offered.RemovalOffers[0].PreviousVaultHash)
	require.Equal(t, uint64(1), offered.RemovalOffers[0].Sequence)

	gives := 0

	for _, seat := range offered.RemovalOffers[0].Seats {
		if previous, ok := seat.PreviousHolder.Get(); ok {
			gives++
			require.Equal(t, live.self.id, previous.SignerID)
			require.Equal(t, newcomer.id, seat.Holder.SignerID)
			require.Equal(t, artifacts.PartyName(live.self.id), seat.Seat)
		}
	}

	require.Equal(t, 1, gives, "the offer gives this node's seat away and no other")

	other := live.memberVault(t)
	live.invited(t, successor(t, other.first, live.now, map[uuid.UUID]chainHolder{other.b.id: live.holder(t)}))

	page, err := reads.service.ListAndCount(t.Context(), reads.principal, vaultservice.ListDTO{})
	require.NoError(t, err)
	require.Len(t, page.Items, 2)

	for _, item := range page.Items {
		require.True(t, item.ReplacementInProgress, "vault %s", item.VaultID)
	}
}

// A warning names a participant that a version these managers accepted
// removes and that another proposal still seats. A proposal nobody here
// decided removes nobody, whatever it says.
func TestWarningsNameKeptRemovedParticipantsFromTheManagersOwnAcceptance(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	reads := live.reads(t, nil)

	member := live.memberVault(t)
	accepted := live.invited(t,
		successor(t, member.first, live.now, map[uuid.UUID]chainHolder{member.c.id: live.holder(t)}))
	live.managersAccept(t, accepted)

	keeping := live.invited(t,
		successor(t, member.first, live.now.Add(time.Second), map[uuid.UUID]chainHolder{member.b.id: live.holder(t)}))
	undecided := live.invited(t, successor(t, member.first, live.now.Add(2*time.Second),
		map[uuid.UUID]chainHolder{live.self.id: live.holder(t)}))

	require.Equal(t, []view.InvitationWarningView{{Kind: "keeps_removed_participant", SignerID: member.c.id}},
		reads.invitation(t, keeping.InvitationID).Warnings)
	require.Empty(t, reads.invitation(t, accepted.InvitationID).Warnings,
		"the accepted version seats nobody it removes")

	for _, warning := range reads.invitation(t, keeping.InvitationID).Warnings {
		require.NotEqual(t, live.self.id, warning.SignerID,
			"the undecided proposal %s that removes this node raises no warning", undecided.InvitationID)
	}

	revocable := reads.invitation(t, accepted.InvitationID)
	require.Equal(t, "accepted", revocable.State)
	require.Equal(t, accepted.ExpiresAt.Add(vault.RevocationDelay), revocable.RevocableFrom.Val)
}

// The accounts at risk are computed when the invitation is read, each account
// judged under the version its manifest names. An account on the first
// version of a vault whose next version already replaced one holder loses
// signing when a proposal replaces a second holder of that version, and keeps
// it when the proposal replaces only the newcomer. When the accounts cannot be
// read, the invitation read fails; it is never shown as "no account at risk".
func TestTheAccountsAtRiskAreComputedAtReadTimeAndAFailedReadFails(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)

	member := live.memberVault(t)
	newcomer := live.holder(t)
	next := successor(t, member.first, live.now, map[uuid.UUID]chainHolder{member.c.id: newcomer})
	live.invited(t, next)
	require.NoError(t, live.makeFinal(t, live.entry(t, next)))

	onFirst := live.account(t, member.vaultID, member.first.Hash())
	losing := live.invited(t, successor(t, next, live.now, map[uuid.UUID]chainHolder{member.b.id: live.holder(t)}))
	keeping := live.invited(t,
		successor(t, next, live.now.Add(time.Second), map[uuid.UUID]chainHolder{newcomer.id: live.holder(t)}))

	reads := live.reads(t, nil)
	require.Equal(t, []uuid.UUID{onFirst.UUID()}, reads.invitation(t, losing.InvitationID).AccountsLosingSigning,
		"the account keeps one holder of its version's two")
	require.Empty(t, reads.invitation(t, keeping.InvitationID).AccountsLosingSigning,
		"the account keeps both holders of its version that are still seated")

	failing := live.reads(t, failingAccounts{})

	_, err := failing.service.FindInvitation(t.Context(), failing.principal, losing.InvitationID)
	require.ErrorIs(t, err, errTestDouble)

	_, err = failing.service.ListInvitations(t.Context(), failing.principal, vaultservice.ListDTO{})
	require.ErrorIs(t, err, errTestDouble, "the page fails rather than show a line without its accounts")

	first, err := failing.service.FindInvitation(t.Context(), failing.principal, ids.InvitationID(member.vaultID))
	require.NoError(t, err, "a first version reads no accounts")
	require.Empty(t, first.Item.AccountsLosingSigning)
}

// account stores an account of the vault created under the version with this
// hash, as key generation stores one.
func (l *chainLive) account(t *testing.T, vaultID ids.VaultID, versionHash string) ids.AccountID {
	t.Helper()

	manifest := fakeaccount.Manifest()
	manifest.VaultHash = versionHash
	require.NoError(t, manifest.Validate())

	value, err := account.NewAccount(vaultID, *manifest, l.now)
	require.NoError(t, err)

	require.NoError(t, l.ownerUnit.Do(t.Context(), func(ctx context.Context) error {
		_, _, createErr := postgres.NewAccountRepo(l.owner).Create(ctx, value, &account.Epoch{
			AccountID: value.AccountID, KeyEpoch: value.KeyEpoch,
			State: account.EpochStatePreparing, CreatedAt: l.now, UpdatedAt: l.now,
		})

		return createErr
	}))

	return value.AccountID
}

// failingAccounts is an accounts table that cannot be read.
type failingAccounts struct{}

func (failingAccounts) SelectByVaultID(context.Context, ids.VaultID) ([]*account.Account, error) {
	return nil, errTestDouble
}

// reject rejects a stored proposal on the node's own at its deadline, by
// the fixture's clock.
func (l *chainLive) rejectAtDeadline(t *testing.T, proposal artifacts.VaultManifest) {
	t.Helper()

	handled, err := l.rejections.Reject(t.Context(), proposal.Hash(), vault.RejectionCauseDeadline)
	require.NoError(t, err)
	require.Equal(t, vault.HandlingRejectedByNode, handled.Handling)
}

// undecidedJoining counts the joining vaults that hold no decision of either
// kind: the ones the bound on joining vaults may evict.
const undecidedJoining = `
SELECT count(*) FROM vaults AS a
WHERE a.state = 'joining'
  AND NOT EXISTS (
      SELECT 1 FROM vault_invitations AS i
      WHERE i.vault_id = a.vault_id
        AND (i.manager_decision IS NOT NULL OR i.node_rejected_at IS NOT NULL OR i.revoked_at IS NOT NULL))`

// A proposal the node rejected on its own keeps the first version and the
// lineage entries it rests on for as long as the node must remember that
// rejection. A proposal under another first version is refused meanwhile and
// stores nothing, and the managers' reads keep showing the rejected one. Once
// both the rejected proposal's deadline and the rejection lie the retention
// in the past, the other first version is taken: the rejected proposal goes
// with everything it rested on, the vault holds no decision any more and may
// be evicted again, and the node may reject on its own there again.
func TestAProposalTheNodeRejectedKeepsWhatItRestsOnUntilTheRejectionIsForgotten(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	vaultID := uuid.Must(uuid.NewV7())

	first := live.joinPath(t, vaultID, live.now)
	live.sendLineage(t, first.vaultID, first.lineage...)
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, first.proposal).Handling)

	deadline := time.UnixMilli(first.proposal.ExpiresAtUnixMs).UTC()
	live.now = deadline.Add(time.Minute)
	live.rejectAtDeadline(t, first.proposal)

	rejected := live.invitationOf(t, first.proposal.Hash())
	require.Equal(t, 1, live.rows(t, "vault_invitations", "node_rejected_at IS NOT NULL"))
	require.Equal(t, 1, live.newcomerRejections(t))

	second := live.joinPath(t, vaultID, live.now)
	require.NotEqual(t, first.root.Hash(), second.root.Hash(), "the premise fails: one first version")

	// Inside the retention: refused, nothing stored, the reads unchanged.
	live.now = live.now.Add(vault.OwnRejectionRetention - time.Minute)
	before := live.snapshot(t)

	require.Equal(t, vault.DroppedFor(vault.DropReasonRootMismatch),
		live.sendLineage(t, second.vaultID, second.lineage...))
	// The lineage was refused, so the invitation has none to be judged on: the
	// node asks for it again and stores nothing.
	asked := len(live.requester.calls())
	invited := live.invite(t, second.proposal)
	require.Equal(t, vault.HandlingLineageRequested, invited.Handling)
	require.Equal(t, vault.ReasonLineageMismatch, invited.Reason)
	require.Len(t, live.requester.calls(), asked+1)
	require.Equal(t, before, live.snapshot(t), "a proposal under another first version changed the vault")

	reads := live.reads(t, nil)
	listed := reads.list(t, "", 100, 1)
	require.Equal(t, []uuid.UUID{rejected.InvitationID.UUID()}, listedIDs(listed.Items))
	require.Equal(t, "rejected", listed.Items[0].State)
	require.Equal(t, listed.Items[0], reads.invitation(t, rejected.InvitationID))
	require.Equal(t, 1, reads.list(t, "", 100, 1, "rejected").Total)

	redelivered := live.invite(t, first.proposal)
	require.Equal(t, vault.HandlingAnsweredStored, redelivered.Handling)
	require.NotNil(t, redelivered.Answer, "the stored rejection is the answer")
	require.Equal(t, rejected.NodeRejection.ArtifactBytes, redelivered.Answer.ArtifactBytes)

	// Both the deadline and the rejection are the retention in the past: the
	// other first version is taken, and what rested on the old one goes.
	live.now = deadline.Add(time.Minute).Add(vault.OwnRejectionRetention)
	again := second.next(t, live.self, live.now)
	require.Equal(t, vault.HandlingLineageHeld, live.sendLineage(t, second.vaultID, second.lineage...).Handling)
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, again).Handling)

	memory := live.memory(t, second.vaultID)
	require.Equal(t, second.root.Hash(), memory.Vault.VaultHash)

	stored := make([]string, 0, len(memory.Versions))
	for _, version := range memory.Versions {
		stored = append(stored, version.VaultHash)
	}

	require.ElementsMatch(t, []string{second.v1.Hash(), again.Hash()}, stored,
		"a row of the old first version's lineage was kept")
	require.Zero(t, live.rows(t, "vault_invitations", "vault_hash = $1", first.proposal.Hash()))
	require.Zero(t, live.newcomerRejections(t), "the forgotten rejection still counts against the node-wide bound")
	require.Zero(t, live.rows(t, "vault_invitations", "node_rejected_at IS NOT NULL"))
	require.Equal(t, 1, live.rows(t, "vault_versions", "status = 'provisional'"))

	listed = reads.list(t, "", 100, 1)
	require.Len(t, listed.Items, 1)
	require.Equal(t, again.Hash(), listed.Items[0].VaultHash)
	require.Equal(t, "pending", listed.Items[0].State)

	_, err := reads.service.FindInvitation(t.Context(), reads.principal, rejected.InvitationID)
	require.ErrorIs(t, err, errorz.InvitationNotFound)

	var undecided int

	require.NoError(t, live.owner.Client(t.Context()).QueryRow(t.Context(), undecidedJoining).Scan(&undecided))
	require.Equal(t, 1, undecided, "the vault holds no decision and the bound may evict it again")

	// The slots the forgotten rejection held are free: the node rejects the
	// new proposal at its deadline.
	live.now = time.UnixMilli(again.ExpiresAtUnixMs).UTC().Add(time.Minute)
	live.rejectAtDeadline(t, again)
	require.Equal(t, 1, live.rows(t, "vault_invitations", "node_rejected_at IS NOT NULL"))
	require.Equal(t, 1, live.newcomerRejections(t))
}

// newcomerRejectionsCounted counts what the node-wide bound on its own
// rejections in joining vaults counts: proposals it rejected on its own in a
// joining vault whose managers decided nothing.
const newcomerRejectionsCounted = `
SELECT count(*)
FROM vaults AS a
JOIN vault_invitations AS i ON i.vault_id = a.vault_id
WHERE a.state = 'joining'
  AND i.node_rejected_at IS NOT NULL
  AND i.manager_decision IS NULL
  AND NOT EXISTS (
      SELECT 1 FROM vault_invitations AS d
      WHERE d.vault_id = a.vault_id AND d.manager_decision IS NOT NULL)`

func (l *chainLive) newcomerRejections(t *testing.T) int {
	t.Helper()

	var count int

	require.NoError(t, l.owner.Client(t.Context()).QueryRow(t.Context(), newcomerRejectionsCounted).Scan(&count))

	return count
}

// undecidedJoiningVaults is how many joining vaults hold no decision of either
// kind.
func (l *chainLive) undecidedJoiningVaults(t *testing.T) int {
	t.Helper()

	var count int

	require.NoError(t, l.owner.Client(t.Context()).QueryRow(t.Context(), undecidedJoining).Scan(&count))

	return count
}

// forgettableRetake is a joining vault whose only proposal the node rejected
// at its deadline, a retention ago, and a proposal on another first version
// that retaking the vault would store; the bound on joining vaults holds as
// many other undecided joining vaults as it keeps.
type forgettableRetake struct {
	vaultID ids.VaultID
	again   artifacts.VaultManifest
	others  []ids.VaultID
}

func (l *chainLive) forgettableRetake(t *testing.T) forgettableRetake {
	t.Helper()

	vaultID := uuid.Must(uuid.NewV7())
	first := l.joinPath(t, vaultID, l.now)
	l.sendLineage(t, first.vaultID, first.lineage...)
	require.Equal(t, vault.HandlingStoredPending, l.invite(t, first.proposal).Handling)

	deadline := time.UnixMilli(first.proposal.ExpiresAtUnixMs).UTC()
	l.now = deadline.Add(time.Minute)
	l.rejectAtDeadline(t, first.proposal)

	l.now = deadline.Add(time.Minute).Add(vault.OwnRejectionRetention)
	second := l.joinPath(t, vaultID, l.now)
	require.Equal(t, vault.HandlingLineageHeld, l.sendLineage(t, second.vaultID, second.lineage...).Handling)

	retake := forgettableRetake{vaultID: first.vaultID, again: second.proposal}
	for range vault.MaxUndecidedJoining {
		retake.others = append(retake.others, l.joiningVault(t, l.firstVersion(t, l.holder(t), l.holder(t))))
	}

	require.Equal(t, vault.MaxUndecidedJoining, l.undecidedJoiningVaults(t), "the premise fails: the bound is not full")

	return retake
}

// Retaking a joining vault forgets its old rejections, after which the vault
// holds no decision and counts against the bound on joining vaults again, so
// room is made there first: the oldest undecided joining vault goes, and the
// bound is never exceeded. With none that may go, the retake is refused for
// want of room and nothing changes.
func TestRetakingAJoiningVaultMakesRoomInTheJoiningBoundFirst(t *testing.T) {
	t.Parallel()

	t.Run("room is made", func(t *testing.T) {
		t.Parallel()

		live := newChainLive(t)
		retake := live.forgettableRetake(t)

		require.Equal(t, vault.HandlingStoredPending, live.invite(t, retake.again).Handling)
		require.Equal(t, vault.MaxUndecidedJoining, live.undecidedJoiningVaults(t), "the bound was exceeded")

		gone := 0

		for _, other := range retake.others {
			if live.rows(t, "vaults", "vault_id = $1", other.UUID()) == 0 {
				gone++
			}
		}

		require.Equal(t, 1, gone, "exactly one undecided joining vault made room")
		require.Equal(t, 1, live.rows(t, "vaults", "vault_id = $1", retake.vaultID.UUID()))
	})

	t.Run("no room", func(t *testing.T) {
		t.Parallel()

		live := newChainLive(t)
		retake := live.forgettableRetake(t)

		// Another unit holds every undecided joining vault, so none may go.
		locked, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
		others := make([]string, 0, len(retake.others))

		for _, other := range retake.others {
			others = append(others, other.UUID().String())
		}

		go func() {
			done <- live.ownerUnit.Do(context.WithoutCancel(t.Context()), func(ctx context.Context) error {
				_, err := live.owner.Client(ctx).Exec(ctx,
					`SELECT 1 FROM vaults WHERE vault_id = ANY ($1::text[]::uuid[]) FOR UPDATE`, others)
				close(locked)
				<-release

				return err
			})
		}()

		var once sync.Once

		t.Cleanup(func() { once.Do(func() { close(release) }) })

		<-locked

		before := live.snapshot(t)
		handled := live.invite(t, retake.again)

		once.Do(func() { close(release) })
		require.NoError(t, <-done)

		require.Equal(t, vault.HandlingNoRoom, handled.Handling)
		require.Equal(t, before, live.snapshot(t), "a retake with no room changed what the node holds")
		require.Equal(t, vault.MaxUndecidedJoining, live.undecidedJoiningVaults(t))
	})
}

// An invitation id names one invitation. Should a later version's invitation
// carry the id of a vault, whose first version's invitation has that id too,
// the lookup answers the later version's invitation, and the list shows both.
func TestALookupByIDPrefersTheLaterVersionsInvitation(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	reads := live.reads(t, nil)

	other := live.memberVault(t)
	member := live.memberVault(t)
	later := live.invitedLaterAs(t, ids.InvitationID(other.vaultID),
		successor(t, member.first, live.now, map[uuid.UUID]chainHolder{member.b.id: live.holder(t)}), live.now)

	found := reads.invitation(t, later.InvitationID)
	require.Equal(t, "replacement", found.Kind)
	require.Equal(t, member.vaultID.UUID(), found.VaultID)

	kinds := []string{}

	for _, item := range reads.list(t, "", 100, 1).Items {
		if item.InvitationID == other.vaultID.UUID() {
			kinds = append(kinds, item.Kind)
		}
	}

	require.ElementsMatch(t, []string{"vault", "replacement"}, kinds)
}

// A later version first seen after its deadline, on the version the node
// could take next, is shown expired until the node's rejection of it is
// stored: no decision, nothing to revoke.
func TestAnExpiredLaterVersionIsShownExpired(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	reads := live.reads(t, nil)

	member := live.memberVault(t)
	late := successor(t, member.first, live.now.Add(-2*time.Hour),
		map[uuid.UUID]chainHolder{member.b.id: live.holder(t)})
	require.Equal(t, vault.HandlingStoredPending, live.invite(t, late).Handling)

	listed := reads.list(t, "", 100, 1, "expired")
	require.Len(t, listed.Items, 1)
	require.Equal(t, late.Hash(), listed.Items[0].VaultHash)
	require.Equal(t, "expired", listed.Items[0].State)
	require.Empty(t, listed.Items[0].Decision)
	require.False(t, listed.Items[0].RevocableFrom.Valid)
	require.Zero(t, reads.list(t, "", 100, 1, "pending", "withdrawn").Total, "an expired line is shown once")
}

// accountsOn stores count active accounts of the vault created under the
// version with this hash, in one statement per table, and returns them
// ascending. The rows are the ones the at-risk list reads: each account's
// own manifest names its version. The share, the epoch and the certificate a
// key generation leaves are not made: one epoch and one certificate row per
// account stand in for them, carrying no key, only because an active
// account row references them.
func (l *chainLive) accountsOn(t *testing.T, vaultID ids.VaultID, versionHash string, count int) []ids.AccountID {
	t.Helper()

	return storeAccountsOn(t, l.owner, vaultID, versionHash, count, l.now)
}

func storeAccountsOn(
	t *testing.T, owner postgres.Handle, vaultID ids.VaultID, versionHash string, count int, now time.Time,
) []ids.AccountID {
	t.Helper()

	stored := make([]ids.AccountID, 0, count)
	accountIDs := make([]string, 0, count)
	manifests := make([][]byte, 0, count)
	hashes := make([]string, 0, count)

	var template *account.Account

	for range count {
		manifest := fakeaccount.Manifest()
		manifest.VaultHash = versionHash
		require.NoError(t, manifest.Validate())

		value, err := account.NewAccount(vaultID, *manifest, now)
		require.NoError(t, err)

		template = value
		stored = append(stored, value.AccountID)
		accountIDs = append(accountIDs, value.AccountID.String())
		manifests = append(manifests, manifest.Canonical())
		hashes = append(hashes, value.AccountManifestHash)
	}

	require.NotNil(t, template, "no account to store")

	statements := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO accounts (account_id, vault_id, address_format, chain_family, suite, key_epoch, state,
			manifest_canonical, account_manifest_hash, public_key, address, created_at, updated_at)
		  SELECT a.id::uuid, $2, $3, $4, $5, 0, 'failed', a.manifest, a.hash, '\x02'::bytea, 'stand-in', $6, $6
		  FROM unnest($1::text[], $7::bytea[], $8::text[]) AS a(id, manifest, hash)`,
			[]any{accountIDs, vaultID.UUID(), string(template.AddressFormat), string(template.Family),
				string(template.Suite), now, manifests, hashes}},
		{`INSERT INTO account_epochs (account_id, key_epoch, state, created_at, updated_at)
		  SELECT id::uuid, 0, 'active', $2, $2 FROM unnest($1::text[]) AS id`, []any{accountIDs, now}},
		{`INSERT INTO account_certificates (account_id, key_epoch, certificate_bytes, certificate_hash,
			acceptance_bytes, acceptance_hash, created_at, updated_at)
		  SELECT id::uuid, 0, '\x01'::bytea, 'sha256:' || encode(sha256(uuid_send(id::uuid)), 'hex'),
			'\x01'::bytea, 'sha256:' || encode(sha256(uuid_send(id::uuid)), 'hex'), $2, $2
		  FROM unnest($1::text[]) AS id`, []any{accountIDs, now}},
		{`UPDATE accounts SET state = 'active',
			active_certificate_hash = 'sha256:' || encode(sha256(uuid_send(account_id)), 'hex')
		  WHERE account_id = ANY($1::text[]::uuid[])`, []any{accountIDs}},
	}

	require.NoError(t, postgres.NewManager(owner).Do(t.Context(), func(ctx context.Context) error {
		for _, statement := range statements {
			_, err := owner.TxClient(ctx).Exec(ctx, statement.sql, statement.args...)
			if err != nil {
				return err
			}
		}

		return nil
	}))

	slices.SortFunc(stored, ids.AccountID.Compare)

	return stored
}

// roundOf is a round the node took part in for an account, as it stores one:
// under version, with a key set that names every holder of version on its
// seat under issue 1, and the copies the node verified of seats.
type roundOf struct {
	account ids.AccountID
	version artifacts.VaultManifest
	seats   []string
	// certificate is the account certificate's file, kept only for an
	// account the node does not hold.
	certificate *artifacts.AccountCertificate
	// certificateHash, when set, is the certificate the round names in
	// place of the one its file holds.
	certificateHash string
}

// confirmRound stores the round confirmed, through the steps the signer
// process takes: the account's backup record, the round started, attested
// with its copies, then confirmed.
func confirmRound(t *testing.T, owner postgres.Handle, round roundOf, now time.Time) {
	t.Helper()

	roundID := ids.RoundID(uuid.Must(uuid.NewV7()))
	vaultID := ids.VaultID(round.version.VaultID)
	set := artifacts.RecoveryKeySet{VaultID: round.version.VaultID, VaultHash: round.version.Hash()}

	for index, holder := range round.version.Participants {
		seat, seated := round.version.SeatOf(holder.SignerID)
		require.True(t, seated)

		set.Entries = append(set.Entries, artifacts.RecoveryKeySetEntry{
			Seat: seat, SignerID: holder.SignerID, Issue: 1, PublicKey: bytes.Repeat([]byte{byte(0x10 + index)}, 65),
		})
	}

	slices.SortFunc(set.Entries, func(a, b artifacts.RecoveryKeySetEntry) int {
		return strings.Compare(a.Seat, b.Seat)
	})

	stored := backup.Round{
		AccountID: round.account, RoundID: roundID, VaultID: vaultID, VaultHash: round.version.Hash(),
		KeySet: set, CertificateHash: hashOf("certificate of " + round.account.String()),
		State: backup.RoundStateStarted, StartedAt: now,
		OwnCopy: &backup.Signed{
			Canonical: bytes.Repeat([]byte{0xc0}, 300), IdentitySignature: bytes.Repeat([]byte{0xc1}, 64),
		},
	}

	if round.certificate != nil {
		stored.CertificateHash = round.certificate.Hash()
		stored.CertificateFile = round.certificate.EncodeFile()
		stored.OwnCopy = nil
	}

	if round.certificateHash != "" {
		stored.CertificateHash = round.certificateHash
	}

	copies := make([]backup.Copy, 0, len(round.seats))

	for _, seat := range round.seats {
		holder, held := round.version.HolderOf(seat)
		require.True(t, held, "the version holds no seat %s", seat)

		copies = append(copies, backup.Copy{
			AccountID: round.account, RoundID: roundID, Seat: seat, SignerID: ids.SignerID(holder.SignerID),
			BackupHash: hashOf("copy " + roundID.String() + " " + seat), OwnPublicShare: bytes.Repeat([]byte{0x02}, 33),
			Artifact: backup.Signed{
				Canonical: bytes.Repeat([]byte{0xb0}, 500), IdentitySignature: bytes.Repeat([]byte{0xb1}, 64),
			},
		})
	}

	backups := postgres.NewBackupRepo(owner)

	require.NoError(t, postgres.NewManager(owner).Do(t.Context(), func(ctx context.Context) error {
		_, _, err := postgres.NewVaultRepo(owner).GetLockByVaultID(ctx, vaultID)
		if err != nil {
			return err
		}

		err = backups.PutAccount(ctx, backup.AccountRounds{
			AccountID: round.account, VaultID: vaultID, GreatestRoundID: roundID,
		}, now)
		if err != nil {
			return err
		}

		err = backups.InsertRound(ctx, stored)
		if err != nil {
			return err
		}

		err = backups.RecordAttestation(ctx, round.account, roundID, backup.Signed{
			Canonical: []byte("attestation " + roundID.String()), IdentitySignature: bytes.Repeat([]byte{0xa1}, 64),
		}, copies, now)
		if err != nil {
			return err
		}

		return backups.Confirm(ctx, round.account, roundID, []backup.SignedAttestation{{
			Canonical: []byte("result " + roundID.String()), IdentitySignature: bytes.Repeat([]byte{0xe1}, 64),
			IdentityPublicKey: bytes.Repeat([]byte{0xe2}, 32),
		}}, now)
	}))
}

// holdsIssues records the newest recovery key announcement the node verified
// from a holder of the vault: it still holds issues.
func holdsIssues(
	t *testing.T, owner postgres.Handle, vaultID ids.VaultID, holder ids.SignerID, now time.Time, issues ...uint64,
) {
	t.Helper()

	require.NoError(t, postgres.NewManager(owner).Do(t.Context(), func(ctx context.Context) error {
		_, _, err := postgres.NewVaultRepo(owner).GetLockByVaultID(ctx, vaultID)
		if err != nil {
			return err
		}

		return postgres.NewRecoveryKeyRepo(owner).PutSeen(ctx, backup.SeenKey{
			VaultID: vaultID, SignerID: holder, Issue: slices.Max(issues), PublicKey: bytes.Repeat([]byte{0x04}, 65),
			HeldIssues: issues, RaisedAt: now,
			Announcement: backup.Signed{
				Canonical:         []byte("announcement of " + holder.String()),
				IdentitySignature: bytes.Repeat([]byte{0xd1}, 64),
			},
		}, now)
	}))
}

// seatOf is the seat the holder holds in version.
func seatOf(t *testing.T, version artifacts.VaultManifest, holder uuid.UUID) string {
	t.Helper()

	seat, seated := version.SeatOf(holder)
	require.True(t, seated, "the version does not seat %s", holder)

	return seat
}

// atRisk is the at-risk list the managers confirm, written out by hand: the
// accounts that lose signing, then those that lose restorability.
func atRisk(signing, restorability []ids.AccountID) []vault.AtRisk {
	list := make([]vault.AtRisk, 0, len(signing)+len(restorability))

	for _, accountID := range signing {
		list = append(list, vault.AtRisk{AccountID: accountID, Reason: vault.AtRiskReasonSigning})
	}

	for _, accountID := range restorability {
		list = append(list, vault.AtRisk{AccountID: accountID, Reason: vault.AtRiskReasonRestorability})
	}

	return list
}

func accountsUUIDs(values ...ids.AccountID) []uuid.UUID {
	out := make([]uuid.UUID, 0, len(values))
	for _, value := range values {
		out = append(out, value.UUID())
	}

	return out
}

// emptyAtRiskHash is the hash of the empty at-risk list.
const emptyAtRiskHash = "sha256:600e751dd64f1f3fb86ae9bd0d54e3a6a1762af31d15567898830b4adbe60b4b"

// A vault version whose leaving holder never published a copy of its seat:
// no account the leaving holder's seat belongs to can be restored once the
// version is in force, whatever the copies of the other seats. Every such
// account is listed as losing restorability; one that also loses signing is
// listed once, as losing signing; and the hash is the at-risk list's.
func TestAnInvitationListsAccountsLosingRestorability(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	reads := live.reads(t, nil)

	member := live.memberVault(t)
	newcomer := live.holder(t)
	next := successor(t, member.first, live.now, map[uuid.UUID]chainHolder{member.c.id: newcomer})
	live.invited(t, next)
	require.NoError(t, live.makeFinal(t, live.entry(t, next)))

	onFirst := live.accountsOn(t, member.vaultID, member.first.Hash(), 1)
	onNext := live.accountsOn(t, member.vaultID, next.Hash(), 2)

	for _, holder := range []chainHolder{live.self, newcomer} {
		holdsIssues(t, live.owner, member.vaultID, holder.signerID(), live.now, 1)
	}

	confirmRound(t, live.owner, roundOf{
		account: onNext[0], version: next,
		seats: []string{seatOf(t, next, live.self.id), seatOf(t, next, newcomer.id)},
	}, live.now)

	leaving := live.invited(t, successor(t, next, live.now, map[uuid.UUID]chainHolder{member.b.id: live.holder(t)}))

	shown := reads.invitation(t, leaving.InvitationID)
	require.Equal(t, accountsUUIDs(onFirst...), shown.AccountsLosingSigning,
		"the account keeps one holder of its version's two")
	require.Equal(t, accountsUUIDs(onNext...), shown.AccountsLosingRestorability,
		"no copy of the leaving holder's seat restores either account; the one losing signing is listed once")
	require.Equal(t, vault.AtRiskHash(atRisk(onFirst, onNext)), shown.AccountsAtRiskHash)

	failing := live.readsOver(t, nil, failingFacts{roundsFail: true})

	_, err := failing.service.FindInvitation(t.Context(), failing.principal, leaving.InvitationID)
	require.ErrorIs(t, err, errTestDouble, "the read fails rather than show a shorter list")

	failing = live.readsOver(t, nil, failingFacts{roundsFail: false})

	_, err = failing.service.ListInvitations(t.Context(), failing.principal, vaultservice.ListDTO{})
	require.ErrorIs(t, err, errTestDouble, "the page fails rather than show a line without its accounts")

	first, err := failing.service.FindInvitation(t.Context(), failing.principal, ids.InvitationID(member.vaultID))
	require.NoError(t, err, "a first version reads no backup")
	require.Equal(t, emptyAtRiskHash, first.Item.AccountsAtRiskHash)
}

// A line of the list carries what the single read shows of its accounts at
// risk: the same lists, from which the transport writes only the counts, and
// the same hash; a first version's line carries the empty list's hash.
func TestListItemsCarryCountsAndTheHash(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	reads := live.reads(t, nil)

	member := live.memberVault(t)
	onFirst := live.accountsOn(t, member.vaultID, member.first.Hash(), 3)
	leaving := live.invited(t,
		successor(t, member.first, live.now, map[uuid.UUID]chainHolder{member.c.id: live.holder(t)}))

	single := reads.invitation(t, leaving.InvitationID)
	require.Equal(t, accountsUUIDs(onFirst...), single.AccountsLosingRestorability)
	require.Empty(t, single.AccountsLosingSigning)

	lines := map[uuid.UUID]view.InvitationView{}
	for _, item := range reads.list(t, "received_at", 100, 1).Items {
		lines[item.InvitationID] = item
	}

	require.Len(t, lines, 2)

	line := lines[leaving.InvitationID.UUID()]
	require.Equal(t, single.AccountsAtRiskHash, line.AccountsAtRiskHash)
	require.Equal(t, single.AccountsLosingRestorability, line.AccountsLosingRestorability)
	require.Equal(t, single.AccountsLosingSigning, line.AccountsLosingSigning)
	require.Equal(t, emptyAtRiskHash, lines[member.vaultID.UUID()].AccountsAtRiskHash)
}

// A node that joined a vault with a later version holds no row of an account
// made before it joined; it knows the account only from a round it
// confirmed, through the certificate file it stored with the round. That
// account is judged under the version its certificate names, and listed.
// The certificate file is read in either layout: of the second for an
// account of a vault that names seats, of the first for one an earlier
// build made.
func TestAnInvitationCoversAccountsKnownOnlyFromConfirmedRounds(t *testing.T) {
	t.Parallel()

	for name, made := range map[string]struct {
		first   func(*testing.T, []backuptest.Party, accessrule.Rule) artifacts.VaultManifest
		certify func(*testing.T, []backuptest.Party, artifacts.VaultManifest, chain.Set) backuptest.Account
	}{
		"a second-layout certificate": {backuptest.FirstVersionV2, backuptest.CertifiedAccount},
		"a first-layout certificate":  {backuptest.FirstVersion, backuptest.CertifiedAccountV1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			accountsKnownOnlyFromConfirmedRounds(t, made.first, made.certify)
		})
	}
}

func accountsKnownOnlyFromConfirmedRounds(
	t *testing.T,
	makeFirst func(*testing.T, []backuptest.Party, accessrule.Rule) artifacts.VaultManifest,
	certify func(*testing.T, []backuptest.Party, artifacts.VaultManifest, chain.Set) backuptest.Account,
) {
	t.Helper()

	known := newKnownFromRounds(t, makeFirst, certify)

	before := known.reads.invitation(t, known.invitation.InvitationID)
	require.Empty(t, before.AccountsLosingRestorability, "the node knows no account of the vault yet")
	require.Equal(t, emptyAtRiskHash, before.AccountsAtRiskHash)

	known.confirmUnder(t, known.made.Certificate, known.joinerSeat(t))

	shown := known.reads.invitation(t, known.invitation.InvitationID)
	require.Empty(t, shown.AccountsLosingSigning, "the node holds no share of the account")
	require.Equal(t, accountsUUIDs(known.made.ID), shown.AccountsLosingRestorability,
		"the leaving holder's seat of the account's own version has no copy that can be opened")
	require.Equal(t, vault.AtRiskHash(atRisk(nil, []ids.AccountID{known.made.ID})), shown.AccountsAtRiskHash)
}

// knownFromRounds is a vault {A, B, C} whose first version made an account,
// seen by the node of the joiner that took C's seat in the next version,
// joined, and holds no row of the account. An invitation to leaving, which
// gives B's seat to another holder, is pending.
type knownFromRounds struct {
	a, b, joiner backuptest.Party
	first        artifacts.VaultManifest
	made         backuptest.Account
	joined       artifacts.LineageEntry
	leaving      artifacts.LineageEntry
	owner        postgres.Handle
	reads        apiReads
	invitation   vault.Invitation
	now          time.Time
}

func newKnownFromRounds(
	t *testing.T,
	makeFirst func(*testing.T, []backuptest.Party, accessrule.Rule) artifacts.VaultManifest,
	certify func(*testing.T, []backuptest.Party, artifacts.VaultManifest, chain.Set) backuptest.Account,
) *knownFromRounds {
	t.Helper()

	parties := backuptest.NewParties(t, 5)
	a, b, c, joiner, taker := parties[0], parties[1], parties[2], parties[3], parties[4]

	first := makeFirst(t, parties[:3], backuptest.AnyTwo(parties[:3]))
	made := certify(t, parties[:3], first, accountChains())
	joined := backuptest.Successor(t, first, []backuptest.Party{a, b}, joiner, c.ID)
	leaving := backuptest.Successor(t, joined.Manifest, []backuptest.Party{a, joiner}, taker, b.ID)

	database := pgtest.New(t, filepath.Join("..", "..", "..", "database", "postgres", "migrations"))
	owner := postgres.NewHandle(database.Pool(t))
	backuptest.StoreFinalSuccessor(t, database, joiner, joined)

	now := time.Now().UTC().Truncate(time.Millisecond)
	invitation := storeInvitation(t, owner, leaving.Manifest, now)
	reads := composeReads(t, readsSetup{
		dsn: database.DSN, owner: owner, identity: metadataOnly{joiner.Identity}, now: func() time.Time { return now },
	})

	return &knownFromRounds{
		a: a, b: b, joiner: joiner, first: first, made: made, joined: joined, leaving: leaving,
		owner: owner, reads: reads, invitation: invitation, now: now,
	}
}

func (k *knownFromRounds) joinerSeat(t *testing.T) string {
	t.Helper()

	return seatOf(t, k.joined.Manifest, k.joiner.ID.UUID())
}

func (k *knownFromRounds) vaultID() ids.VaultID { return ids.VaultID(k.first.VaultID) }

// confirmUnder confirms a round of the account under the joined version,
// run under certificate, holding the copies of seats.
func (k *knownFromRounds) confirmUnder(t *testing.T, certificate *artifacts.AccountCertificate, seats ...string) {
	t.Helper()

	confirmRound(t, k.owner, roundOf{
		account: k.made.ID, version: k.joined.Manifest, seats: seats, certificate: certificate,
	}, k.now)
}

// judgedUnder is the at-risk list of the account judged under own with the
// rounds the node confirmed, on the node's chain up to joined and against
// leaving.
func (k *knownFromRounds) judgedUnder(t *testing.T, own artifacts.VaultManifest) []vault.AtRisk {
	t.Helper()

	return judging{
		owner: k.owner, self: k.joiner.ID, accountID: k.made.ID,
		finals: []artifacts.VaultManifest{k.first, k.joined.Manifest}, proposed: k.leaving.Manifest,
	}.under(t, own)
}

// judging is what the restorability judgement of one account is made of,
// apart from the account's own version: the node's database, its signer
// id, the account, the node's final versions and the proposed version.
type judging struct {
	owner     postgres.Handle
	self      ids.SignerID
	accountID ids.AccountID
	finals    []artifacts.VaultManifest
	proposed  artifacts.VaultManifest
}

// under is the at-risk list of the account judged under own with every
// round the node confirmed for it, from the rows the node stored: the
// restorability judgement's own answer.
func (j judging) under(t *testing.T, own artifacts.VaultManifest) []vault.AtRisk {
	t.Helper()

	facts := backuptest.StoredFacts(j.owner)
	vaultID := ids.VaultID(own.VaultID)

	var (
		rounds []backup.ConfirmedRound
		held   backup.HeldIssues
	)

	require.NoError(t, postgres.NewManager(j.owner).DoConsistentRead(t.Context(), func(ctx context.Context) error {
		var err error

		rounds, err = facts.ConfirmedRounds(ctx, vaultID)
		if err != nil {
			return err
		}

		held, err = facts.HeldIssues(ctx, vaultID, j.self)

		return err
	}))

	versions := make(map[string]artifacts.VaultManifest, len(j.finals))
	for _, version := range j.finals {
		versions[version.Hash()] = version
	}

	placed := make([]backup.RestorableRound, 0, len(rounds))

	for _, round := range rounds {
		if round.AccountID != j.accountID {
			continue
		}

		version, onChain := versions[round.VaultHash]
		require.True(t, onChain, "round %s ran under a version off the chain", round.RoundID)

		placed = append(placed, backup.RestorableRound{
			RoundID: round.RoundID, Version: version, Keys: round.Keys, Seats: round.Seats,
		})
	}

	losing, err := backup.AccountsLosingRestorability(
		[]backup.RestorabilityAccount{{AccountID: j.accountID, Own: own, Rounds: placed}}, j.finals, j.proposed, held)
	require.NoError(t, err)

	return atRisk(nil, losing)
}

// An account the node knows only from rounds confirmed under several of its
// certificates is judged under the one the node would take as current: the
// highest key epoch whose version is not earlier on the node's chain, here
// a certificate under the joined version, whatever the order the rounds
// were confirmed in. The oldest and the newest round run under the first
// certificate, and a certificate of a higher key epoch under the first
// version is not taken, since its version lies before the joined one. A
// round that holds B's seat, opened by A and the node itself, keeps the
// account off the list under the joined version, though under the
// account's first version, where C's seat needs restoring too, it would
// stay listed.
func TestTheAtRiskListTakesTheCertificateTheNodeWouldMakeCurrent(t *testing.T) {
	t.Parallel()

	for name, order := range map[string][]string{
		"the first certificate confirmed last":  {"next", "made"},
		"the first certificate confirmed first": {"made", "next"},
		"a sibling confirmed first":             {"sibling", "next", "made"},
		"a sibling confirmed last":              {"next", "made", "sibling"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			known := newKnownFromRounds(t, backuptest.FirstVersionV2, backuptest.CertifiedAccount)
			certificates := map[string]*artifacts.AccountCertificate{
				"made":    known.made.Certificate,
				"next":    backuptest.Recertified(t, known.made, known.joined.Manifest, 1).Certificate,
				"sibling": backuptest.Recertified(t, known.made, known.joined.Manifest, 2).Certificate,
				"earlier": backuptest.Recertified(t, known.made, known.first, 3).Certificate,
			}

			known.confirmUnder(t, certificates["made"], known.joinerSeat(t))

			for _, label := range append(slices.Clone(order), "earlier") {
				known.confirmUnder(t, certificates[label], known.joinerSeat(t))
			}

			shown := known.reads.invitation(t, known.invitation.InvitationID)
			require.Empty(t, shown.AccountsLosingSigning, "the node holds no share of the account")
			require.Equal(t, accountsUUIDs(known.made.ID), shown.AccountsLosingRestorability)
			require.Equal(t, vault.AtRiskHash(known.judgedUnder(t, known.joined.Manifest)), shown.AccountsAtRiskHash)

			holdsIssues(t, known.owner, known.vaultID(), known.a.ID, known.now, 1)
			ownIssue(t, known.owner, known.vaultID(), 1, known.now)
			known.confirmUnder(t, certificates["made"], seatOf(t, known.joined.Manifest, known.b.ID.UUID()))

			shown = known.reads.invitation(t, known.invitation.InvitationID)
			require.Empty(t, shown.AccountsLosingRestorability,
				"under the joined version only B's seat needs restoring, and A and the node open its copy")
			require.Equal(t, vault.AtRiskHash(known.judgedUnder(t, known.joined.Manifest)), shown.AccountsAtRiskHash)
			require.Equal(t, emptyAtRiskHash, shown.AccountsAtRiskHash)
			require.Equal(t, atRisk(nil, []ids.AccountID{known.made.ID}), known.judgedUnder(t, known.first),
				"under the first version C's seat needs restoring too, and no round opens it")
		})
	}
}

// The read refuses, as the node's own storage failure, rounds of an account
// whose certificates it cannot place: two different certificates at one
// key epoch, a certificate of a version off the node's chain, a round
// whose file is not the certificate it names and a file of another
// account.
func TestTheAtRiskReadRefusesCertificatesItCannotPlace(t *testing.T) {
	t.Parallel()

	for name, store := range map[string]func(*testing.T, *knownFromRounds){
		"two certificates at one key epoch": func(t *testing.T, known *knownFromRounds) {
			t.Helper()

			one := backuptest.Recertified(t, known.made, known.joined.Manifest, 1)
			other := backuptest.Recertified(t, known.made, known.joined.Manifest, 1)
			other.Certificate.CreatedAtUnixMs++

			known.confirmUnder(t, one.Certificate, known.joinerSeat(t))
			known.confirmUnder(t, other.Certificate, known.joinerSeat(t))
		},
		"a certificate of a version off the chain": func(t *testing.T, known *knownFromRounds) {
			t.Helper()

			known.confirmUnder(t, known.made.Certificate, known.joinerSeat(t))
			known.confirmUnder(t, backuptest.Recertified(t, known.made, known.leaving.Manifest, 1).Certificate,
				known.joinerSeat(t))
		},
		"a file that is not its round's certificate": func(t *testing.T, known *knownFromRounds) {
			t.Helper()

			known.confirmUnder(t, known.made.Certificate, known.joinerSeat(t))
			confirmRound(t, known.owner, roundOf{
				account: known.made.ID, version: known.joined.Manifest, seats: []string{known.joinerSeat(t)},
				certificate: known.made.Certificate, certificateHash: hashOf("another certificate of the account"),
			}, known.now)
		},
		"a file of another account": func(t *testing.T, known *knownFromRounds) {
			t.Helper()

			foreign := *known.made.Certificate
			foreign.AccountID = uuid.Must(uuid.NewV7())

			known.confirmUnder(t, &foreign, known.joinerSeat(t))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			known := newKnownFromRounds(t, backuptest.FirstVersionV2, backuptest.CertifiedAccount)
			store(t, known)

			_, err := known.reads.service.FindInvitation(
				t.Context(), known.reads.principal, known.invitation.InvitationID)
			require.ErrorIs(t, err, errorz.StorageFailure)
		})
	}
}

// A kept holder that switched its account from the certificate of the
// vault's first version to one under the joined version judges the account
// under the joined version, which its account row names: a round of the
// first version still counts through the holders unchanged since it, so
// once one holds B's seat the account is off the list, though under the
// first version, where C's seat needs restoring too, it would stay listed.
func TestTheAtRiskListOfASwitchedAccountIsJudgedFromItsNewVersion(t *testing.T) {
	t.Parallel()

	parties := backuptest.NewParties(t, 6)
	a, b, c, kept, joiner, taker := parties[0], parties[1], parties[2], parties[3], parties[4], parties[5]

	first := backuptest.FirstVersionV2(t, parties[:4], backuptest.AnyTwo(parties[:4]))
	made := backuptest.CertifiedAccount(t, parties[:4], first, accountChains())
	joined := backuptest.Successor(t, first, []backuptest.Party{a, b, kept}, joiner, c.ID)
	next := backuptest.Recertified(t, made, joined.Manifest, 1)
	leaving := backuptest.Successor(t, joined.Manifest, []backuptest.Party{a, kept, joiner}, taker, b.ID)

	database := pgtest.New(t, filepath.Join("..", "..", "..", "database", "postgres", "migrations"))
	owner := postgres.NewHandle(database.Pool(t))
	backuptest.StoreNode(t, database, a, first, &made)
	backuptest.StoreFinalSuccessor(t, database, a, joined)
	backuptest.StoreSwitch(t, database, a, &made, &next)

	now := time.Now().UTC().Truncate(time.Millisecond)
	vaultID := ids.VaultID(first.VaultID)
	invitation := storeInvitation(t, owner, leaving.Manifest, now)
	reads := composeReads(t, readsSetup{
		dsn: database.DSN, owner: owner, identity: metadataOnly{a.Identity}, now: func() time.Time { return now },
	})

	holdsIssues(t, owner, vaultID, kept.ID, now, 1)
	ownIssue(t, owner, vaultID, 1, now)
	confirmRound(t, owner, roundOf{
		account: made.ID, version: joined.Manifest, seats: []string{seatOf(t, joined.Manifest, a.ID.UUID())},
		certificateHash: next.Certificate.Hash(),
	}, now)

	judged := judging{
		owner: owner, self: a.ID, accountID: made.ID,
		finals: []artifacts.VaultManifest{first, joined.Manifest}, proposed: leaving.Manifest,
	}

	shown := reads.invitation(t, invitation.InvitationID)
	require.Empty(t, shown.AccountsLosingSigning, "A, the kept holder and the joiner keep signing")
	require.Equal(t, accountsUUIDs(made.ID), shown.AccountsLosingRestorability, "no round holds B's seat")
	require.Equal(t, vault.AtRiskHash(judged.under(t, joined.Manifest)), shown.AccountsAtRiskHash)

	confirmRound(t, owner, roundOf{
		account: made.ID, version: first, seats: []string{seatOf(t, first, b.ID.UUID())},
		certificateHash: made.Certificate.Hash(),
	}, now)

	shown = reads.invitation(t, invitation.InvitationID)
	require.Empty(t, shown.AccountsLosingSigning)
	require.Empty(t, shown.AccountsLosingRestorability,
		"the first version's round holds B's seat, which A and the kept holder, unchanged since it, open")

	underJoined := judged.under(t, joined.Manifest)
	require.Empty(t, underJoined)
	require.Equal(t, vault.AtRiskHash(underJoined), shown.AccountsAtRiskHash)
	require.Equal(t, atRisk(nil, []ids.AccountID{made.ID}), judged.under(t, first),
		"under the first version C's seat needs restoring too, and no round opens it")
}

// storeInvitation stores a later version pending with its invitation, as the
// signer process stores one it received.
func storeInvitation(
	t *testing.T, owner postgres.Handle, manifest artifacts.VaultManifest, now time.Time,
) vault.Invitation {
	t.Helper()

	received := now.Add(-time.Minute)
	version := vault.Version{
		VaultID: ids.VaultID(manifest.VaultID), VaultHash: manifest.Hash(), Sequence: manifest.Sequence,
		PreviousVaultHash: manifest.PreviousVaultHash, Manifest: manifest, Status: vault.VersionStatusPending,
		ExpiresAt: time.UnixMilli(manifest.ExpiresAtUnixMs).UTC(), ReceivedAt: received, StatusAt: received,
	}
	invitation := vault.Invitation{
		InvitationID: ids.NewInvitationID(), VaultID: version.VaultID, VaultHash: version.VaultHash,
		Kind: vault.InvitationKindReplacement, State: vault.InvitationStatePending,
		ExpiresAt: version.ExpiresAt, ReceivedAt: received, CreatedAt: received, UpdatedAt: received,
	}

	require.NoError(t, postgres.NewManager(owner).Do(t.Context(), func(ctx context.Context) error {
		_, _, err := postgres.NewVaultRepo(owner).GetLockByVaultID(ctx, version.VaultID)
		if err != nil {
			return err
		}

		versions := postgres.NewVaultVersionRepo(owner)

		err = versions.InsertVersion(ctx, version)
		if err != nil {
			return err
		}

		return versions.InsertInvitation(ctx, invitation)
	}))

	return invitation
}

// metadataOnly is a node's identity as a read needs it: who the node is.
type metadataOnly struct {
	identity domainsigner.Identity
}

func (m metadataOnly) Metadata(context.Context) (domainsigner.Identity, error) {
	return m.identity, nil
}

func (metadataOnly) SignVaultDecisionCanonical(context.Context, domainsigner.VaultDecisionCanonical) ([]byte, error) {
	return nil, errTestDouble
}

// accountChains is the set the fixture's EVM account is certified under.
//
//nolint:exhaustive // the fixture's account names one format, so the set carries exactly its family.
func accountChains() chain.Set { return chain.Set{protocol.FamilyEVM: evm.Family{}} }

// An invitation to a version that does not follow the node's current final
// version is shown in full too, never refused for the rounds the node
// confirmed since. A round that ran under a final version later than the one
// the invitation's version follows says nothing of what that version keeps
// and does not count: an account that keeps signing there and whose only
// copy of the leaving seat is from such a round is listed as losing
// restorability. A version that follows no final version of the node's
// chain can never be in force for the node, and lists every account.
func TestTheAtRiskListOfAVersionOffTheCurrentFinalVersion(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	reads := live.reads(t, nil)

	b, c, other := live.holder(t), live.holder(t), live.holder(t)
	first := live.firstVersion(t, live.self, b, c, other)
	vaultID := live.acceptedVault(t, first)
	newcomer := live.holder(t)
	next := successor(t, first, live.now, map[uuid.UUID]chainHolder{c.id: newcomer})
	live.invited(t, next)
	stale := live.invited(t,
		successor(t, first, live.now.Add(time.Second), map[uuid.UUID]chainHolder{b.id: live.holder(t)}))
	require.NoError(t, live.makeFinal(t, live.entry(t, next)))

	onFirst := live.accountsOn(t, vaultID, first.Hash(), 1)

	for _, holder := range []chainHolder{live.self, b, other, newcomer} {
		holdsIssues(t, live.owner, vaultID, holder.signerID(), live.now, 1)
	}

	confirmRound(t, live.owner, roundOf{
		account: onFirst[0], version: next, seats: []string{seatOf(t, next, b.id)},
	}, live.now)

	shown := reads.invitation(t, stale.InvitationID)
	require.Empty(t, shown.AccountsLosingSigning, "the two holders the stale version keeps still sign")
	require.Equal(t, accountsUUIDs(onFirst...), shown.AccountsLosingRestorability,
		"the round under the later final version does not count for the version that follows the first")

	orphanHolder := live.holder(t)
	orphan := successor(t, first, live.now.Add(2*time.Second), map[uuid.UUID]chainHolder{other.id: orphanHolder})
	live.stored(t, orphan, vault.VersionStatusWithdrawn)
	offChain := live.invited(t,
		successor(t, orphan, live.now, map[uuid.UUID]chainHolder{orphanHolder.id: live.holder(t)}))

	shown = reads.invitation(t, offChain.InvitationID)
	require.Empty(t, shown.AccountsLosingSigning, "the two holders the version keeps still sign")
	require.Equal(t, accountsUUIDs(onFirst...), shown.AccountsLosingRestorability,
		"a version off the node's chain lists every account")
}

// The node's own seat counts toward restoring another seat through the
// node's own recovery keys, not through an announcement it saw: a round
// whose key set names the node's own issue opens the leaving seat's copy with
// one other holder once the node holds that issue itself.
func TestTheNodesOwnRecoveryKeysCountForItsSeat(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	reads := live.reads(t, nil)

	kept, leaving, other := live.holder(t), live.holder(t), live.holder(t)
	first := live.firstVersion(t, live.self, kept, leaving, other)
	vaultID := live.acceptedVault(t, first)
	onFirst := live.accountsOn(t, vaultID, first.Hash(), 1)
	holdsIssues(t, live.owner, vaultID, kept.signerID(), live.now, 1)
	confirmRound(t, live.owner, roundOf{
		account: onFirst[0], version: first, seats: []string{seatOf(t, first, leaving.id)},
	}, live.now)

	invitation := live.invited(t,
		successor(t, first, live.now, map[uuid.UUID]chainHolder{leaving.id: live.holder(t)}))
	shown := reads.invitation(t, invitation.InvitationID)
	require.Equal(t, accountsUUIDs(onFirst...), shown.AccountsLosingRestorability,
		"one holder alone cannot open the copy")

	ownIssue(t, live.owner, vaultID, 1, live.now)
	require.Empty(t, reads.invitation(t, invitation.InvitationID).AccountsLosingRestorability,
		"the node's own key and the other holder's open the copy")
}

// ownIssue stores one of the node's own recovery keys of the vault, of
// issue, as the signer process stores the key it issues. The key is a stand
// in: no private key is sealed in it.
func ownIssue(t *testing.T, owner postgres.Handle, vaultID ids.VaultID, issue uint64, now time.Time) {
	t.Helper()

	require.NoError(t, postgres.NewManager(owner).Do(t.Context(), func(ctx context.Context) error {
		_, _, err := postgres.NewVaultRepo(owner).GetLockByVaultID(ctx, vaultID)
		if err != nil {
			return err
		}

		inserted, err := postgres.NewRecoveryKeyRepo(owner).Insert(ctx, backup.OwnKey{
			VaultID: vaultID, Issue: issue, PublicKey: bytes.Repeat([]byte{0x05}, 65),
			Sealed: secret.Sealed{
				KDFVersion: 1, WrappedDEK: bytes.Repeat([]byte{0xd1}, 40), DEKNonce: bytes.Repeat([]byte{0xd2}, 12),
				Nonce: bytes.Repeat([]byte{0xd3}, 12), Ciphertext: bytes.Repeat([]byte{0xd4}, 48),
			},
			Announcement: backup.Signed{
				Canonical: []byte("own announcement"), IdentitySignature: bytes.Repeat([]byte{0xd5}, 64),
			},
			CreatedAt: now,
		})
		require.True(t, inserted)

		return err
	}))
}
