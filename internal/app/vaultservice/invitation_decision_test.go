package vaultservice_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	coreidentity "github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/view"
)

// The managers' decisions on later versions run against a real database
// under the API process's own role, with the real audit chain in the
// decision's own transaction, over what the signer process stored under its
// own role.

// decisionClock is the API process's clock. A test moves it, also while a
// decision is being signed.
type decisionClock struct {
	mu sync.Mutex
	at time.Time
}

func (c *decisionClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.at
}

func (c *decisionClock) set(at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.at = at
}

// countingIdentity signs as this node's identity does, counts what it
// signed, and runs afterSign, when set, once it signed.
type countingIdentity struct {
	*liveIdentity

	mu        sync.Mutex
	signed    int
	afterSign func()
}

func (i *countingIdentity) SignVaultDecisionCanonical(
	_ context.Context, value domainsigner.VaultDecisionCanonical,
) ([]byte, error) {
	signature, err := coreidentity.Sign(i.private, canonical.DomainVaultAcceptance, value)

	i.mu.Lock()
	i.signed++
	hook := i.afterSign
	i.mu.Unlock()

	if hook != nil {
		hook()
	}

	return signature, err
}

func (i *countingIdentity) calls() int {
	i.mu.Lock()
	defer i.mu.Unlock()

	return i.signed
}

// apiDecisions is the management service as the API process composes it
// over the fixture's database, with an owner's principal, a clock of its own
// and an identity that counts what it signs.
type apiDecisions struct {
	service    *vaultservice.Service
	principal  auth.Principal
	authorizer vaultservice.Authorizer
	clock      *decisionClock
	identity   *countingIdentity
}

func (l *chainLive) decisions(t *testing.T, accounts vaultservice.VaultAccounts) *apiDecisions {
	t.Helper()

	return l.decisionsOver(t, accounts, nil)
}

// decisionsOver is decisions with facts, when set, standing in for the
// backup tables.
func (l *chainLive) decisionsOver(
	t *testing.T, accounts vaultservice.VaultAccounts, facts vaultservice.BackupFacts,
) *apiDecisions {
	t.Helper()

	return l.decisionsManaged(t, accounts, facts, nil)
}

// decisionsManaged is decisionsOver with the service's manager wrapped by
// wrap, when set.
func (l *chainLive) decisionsManaged(
	t *testing.T, accounts vaultservice.VaultAccounts, facts vaultservice.BackupFacts,
	wrap func(vaultservice.Manager) vaultservice.Manager,
) *apiDecisions {
	t.Helper()

	api := l.apiHandle(t, 6)

	var manager vaultservice.Manager = postgres.NewManager(api)
	if wrap != nil {
		manager = wrap(manager)
	}
	if accounts == nil {
		accounts = postgres.NewAccountRepo(api)
	}

	if facts == nil {
		facts = backuptest.StoredFacts(api)
	}

	authorizer, principal := businessPrincipal(t, l.owner, l.ownerUnit, "fixture-owner")
	identity := &countingIdentity{liveIdentity: l.identity}
	clock := &decisionClock{at: l.now}

	service, err := vaultservice.New(vaultservice.Params{
		Authorizer: authorizer, Auditor: auditservice.NewChain(postgres.NewAuditEventRepo(api), identity),
		DomainMapper: vaultservice.NewDomainMapper(), Identity: identity, Manager: manager,
		Repo: postgres.NewVaultRepo(api), Invitations: postgres.NewVaultVersionRepo(api), Accounts: accounts,
		BackupFacts: facts, RespMapper: vaultservice.NewRespMapper(), Now: clock.Now,
	})
	require.NoError(t, err)

	return &apiDecisions{
		service: service, principal: principal, authorizer: authorizer, clock: clock, identity: identity,
	}
}

func (d *apiDecisions) accept(
	ctx context.Context, id ids.InvitationID, body *vaultservice.AcceptBody,
) (view.InvitationView, error) {
	return d.acceptAs(ctx, d.principal, id, body)
}

func (d *apiDecisions) acceptAs(
	ctx context.Context, principal auth.Principal, id ids.InvitationID, body *vaultservice.AcceptBody,
) (view.InvitationView, error) {
	resp, err := d.service.AcceptInvitation(ctx, principal, vaultservice.AcceptDTO{
		InvitationID: id.UUID(), Body: body,
	})

	return resp.Item, err
}

func (d *apiDecisions) reject(ctx context.Context, id ids.InvitationID) (view.InvitationView, error) {
	resp, err := d.service.RejectInvitation(ctx, d.principal, id)

	return resp.Item, err
}

func (d *apiDecisions) invitation(t *testing.T, id ids.InvitationID) view.InvitationView {
	t.Helper()

	found, err := d.service.FindInvitation(t.Context(), d.principal, id)
	require.NoError(t, err)

	return found.Item
}

// marks are the confirmations of everything the managers' read of the
// invitation shows them.
func (d *apiDecisions) marks(t *testing.T, id ids.InvitationID) *vaultservice.AcceptBody {
	t.Helper()

	shown := d.invitation(t, id)

	return &vaultservice.AcceptBody{
		VersionHashConfirmed: shown.VaultHash, NewHoldersConfirmed: true,
		RemovedConfirmed: null.From(append([]uuid.UUID{}, shown.RemovedParticipants...)),
		AtRiskHash:       null.From(shown.AccountsAtRiskHash),
	}
}

// requireRefusedUnsigned checks that a decision was refused with the code,
// before anything was signed, and wrote nothing.
func (l *chainLive) requireRefusedUnsigned(
	t *testing.T, decisions *apiDecisions, code *errorz.Error, decide func() error,
) {
	t.Helper()

	before, signed := l.snapshot(t), decisions.identity.calls()

	require.ErrorIs(t, decide(), code)
	require.Equal(t, signed, decisions.identity.calls(), "a refused decision was signed")
	require.Equal(t, before, l.snapshot(t), "a refused decision wrote something")
}

// managerVerdict reads the decision the managers' signed artifact on the
// version carries, verified under this node's identity key.
func (l *chainLive) managerVerdict(t *testing.T, vaultHash string) *artifacts.VaultAcceptance {
	t.Helper()

	stored := l.invitationOf(t, vaultHash)
	require.NotNil(t, stored.Manager, "no decision of the managers is stored")
	require.Equal(t, vault.DecisionSourceManager, stored.Manager.Source)
	require.Equal(t, artifact.Hash(stored.Manager.ArtifactBytes), stored.Manager.ArtifactHash)

	signed, err := artifact.Decode(stored.Manager.ArtifactBytes)
	require.NoError(t, err)

	acceptance, err := artifacts.DecodeVaultAcceptance(signed.Canonical)
	require.NoError(t, err)

	acceptance.IdentitySignature = signed.IdentitySignature
	require.NoError(t, acceptance.Verify(l.self.public), "the stored decision is not this node's signature")
	require.Equal(t, l.self.id, acceptance.SignerID)
	require.Equal(t, vaultHash, acceptance.VaultHash)

	return acceptance
}

// acceptedKnown is every participant known in the vault from a version its
// managers accepted, by the version and the version it follows.
func acceptedKnown(memory vault.Memory) map[string][]ids.SignerID {
	known := map[string][]ids.SignerID{}

	for _, participant := range memory.Known {
		if participant.Origin == vault.KnownOriginAcceptedProposal {
			key := participant.SourceVaultHash + " after " + participant.PreviousVaultHash
			known[key] = append(known[key], participant.SignerID)
		}
	}

	return known
}

// A later version accepted with every mark: the managers' decision is this
// node's signed acceptance of exactly that version, its participants are
// known from an accepted version, and the audit event names the marks and
// the acceptance; the answer is the invitation as committed. Accepting again
// answers the stored decision and signs nothing; rejecting it is too late.
func TestALaterVersionIsAcceptedWithItsMarks(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	member := live.memberVault(t)
	taker := live.holder(t)
	proposal := successor(t, member.first, live.now, map[uuid.UUID]chainHolder{member.c.id: taker})
	invitation := live.invited(t, proposal)

	marks := decisions.marks(t, invitation.InvitationID)
	require.Equal(t, []uuid.UUID{member.c.id}, marks.RemovedConfirmed.Val)
	require.Equal(t, emptyAtRiskHash, marks.AtRiskHash.Val)

	answer, err := decisions.accept(t.Context(), invitation.InvitationID, marks)
	require.NoError(t, err)
	require.Equal(t, "accepted", answer.State)
	require.Equal(t, decisions.invitation(t, invitation.InvitationID), answer,
		"the answer is not the invitation as committed")
	require.Equal(t, 1, decisions.identity.calls())

	acceptance := live.managerVerdict(t, proposal.Hash())
	require.Equal(t, artifacts.DecisionAccepted, acceptance.Decision)
	require.Equal(t, vault.InvitationStateAccepted, live.invitationOf(t, proposal.Hash()).State)

	memory := live.memory(t, member.vaultID)
	require.Equal(t, map[string][]ids.SignerID{
		proposal.Hash() + " after " + member.first.Hash(): signerIDs(member.a, member.b, taker),
	}, acceptedKnown(memory))
	require.Len(t, memory.LiveAcceptances(), 1)

	stored := live.invitationOf(t, proposal.Hash()).Manager
	digest := vault.AcceptanceMarks{
		VersionHash: proposal.Hash(), NewHolders: true, Removed: []ids.SignerID{member.c.signerID()},
		AtRiskHash: emptyAtRiskHash,
	}.Digest(stored.ArtifactHash)
	require.Equal(t, []string{event(audit.EventTypeVaultVersionAccepted, digest, member.vaultID)},
		live.eventsOf(t, member.vaultID), "the acceptance is audited by its marks")

	before := live.snapshot(t)

	again, err := decisions.accept(t.Context(), invitation.InvitationID, marks)
	require.NoError(t, err)
	require.Equal(t, answer, again, "a repeated acceptance answers the stored one")

	_, err = decisions.accept(t.Context(), invitation.InvitationID, nil)
	require.NoError(t, err, "a repeated acceptance is answered before its marks are read")

	_, err = decisions.reject(t.Context(), invitation.InvitationID)
	require.ErrorIs(t, err, errorz.InvitationNotPending)
	require.Equal(t, before, live.snapshot(t), "a repeat or a late rejection wrote something")
	require.Equal(t, 1, decisions.identity.calls(), "a repeat was signed again")
}

// A later version the managers reject: their decision is this node's signed
// rejection, audited by its hash, and nobody becomes known. Rejecting again
// answers the stored rejection; accepting it is too late.
func TestALaterVersionIsRejectedByItsManagers(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	member := live.memberVault(t)
	proposal := successor(t, member.first, live.now, map[uuid.UUID]chainHolder{member.c.id: live.holder(t)})
	invitation := live.invited(t, proposal)

	answer, err := decisions.reject(t.Context(), invitation.InvitationID)
	require.NoError(t, err)
	require.Equal(t, "rejected", answer.State)
	require.Equal(t, "rejected", answer.Decision)
	require.Equal(t, decisions.invitation(t, invitation.InvitationID), answer)

	rejection := live.managerVerdict(t, proposal.Hash())
	require.Equal(t, artifacts.DecisionRejected, rejection.Decision)

	stored := live.invitationOf(t, proposal.Hash())
	require.Equal(t, vault.InvitationStateRejected, stored.State)
	require.Empty(t, acceptedKnown(live.memory(t, member.vaultID)))
	require.Equal(t, []string{event(audit.EventTypeVaultVersionRejected, stored.Manager.ArtifactHash, member.vaultID)},
		live.eventsOf(t, member.vaultID))

	before := live.snapshot(t)

	again, err := decisions.reject(t.Context(), invitation.InvitationID)
	require.NoError(t, err)
	require.Equal(t, answer, again)

	_, err = decisions.accept(t.Context(), invitation.InvitationID, decisions.marks(t, invitation.InvitationID))
	require.ErrorIs(t, err, errorz.InvitationNotPending)
	require.Equal(t, before, live.snapshot(t))
	require.Equal(t, 1, decisions.identity.calls())
}

// An acceptance missing any mark, or carrying one that is not what the node
// shows, is refused before anything is signed, and so is one with no body.
func TestAcceptanceWithoutEachMarkIsRefused(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	member := live.memberVault(t)
	proposal := successor(t, member.first, live.now, map[uuid.UUID]chainHolder{member.c.id: live.holder(t)})
	invitation := live.invited(t, proposal)
	full := decisions.marks(t, invitation.InvitationID)

	without := func(change func(*vaultservice.AcceptBody)) *vaultservice.AcceptBody {
		body := *full
		change(&body)

		return &body
	}

	for name, body := range map[string]*vaultservice.AcceptBody{
		"no body":         nil,
		"no version hash": without(func(b *vaultservice.AcceptBody) { b.VersionHashConfirmed = "" }),
		"another version's hash": without(func(b *vaultservice.AcceptBody) {
			b.VersionHashConfirmed = member.first.Hash()
		}),
		"new holders not confirmed": without(func(b *vaultservice.AcceptBody) { b.NewHoldersConfirmed = false }),
		"removed participants not given": without(func(b *vaultservice.AcceptBody) {
			b.RemovedConfirmed = null.Null[[]uuid.UUID]{}
		}),
		"at-risk hash not given": without(func(b *vaultservice.AcceptBody) {
			b.AtRiskHash = null.Null[string]{}
		}),
		"an at-risk hash of another shape": without(func(b *vaultservice.AcceptBody) {
			b.AtRiskHash = null.From(strings.ToUpper(b.AtRiskHash.Val))
		}),
	} {
		live.requireRefusedUnsigned(t, decisions, errorz.InvitationMarksMissing, func() error {
			_, err := decisions.accept(t.Context(), invitation.InvitationID, body)

			return err
		})
		require.Zero(t, decisions.identity.calls(), name)
	}

	_, err := decisions.accept(t.Context(), invitation.InvitationID, full)
	require.NoError(t, err)
}

// The participants confirmed are compared with the ones the node computes
// the version removes, as a set: each one, and none more. A participant
// listed twice stands in for none left out; the order does not matter.
func TestAcceptanceRequiresEveryRemovedParticipantMark(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	// Two seats may change hands only where any three of five holders sign:
	// fewer seats change than sign, and the three kept still sign.
	kept, leaving, departing := live.holder(t), live.holder(t), live.holder(t)
	first := live.firstVersion(t, live.self, kept, leaving, departing, live.holder(t))
	first.AccessRule.Threshold = 3
	require.NoError(t, first.Validate())
	vaultID := live.acceptedVault(t, first)
	proposal := successor(t, first, live.now,
		map[uuid.UUID]chainHolder{leaving.id: live.holder(t), departing.id: live.holder(t)})
	invitation := live.invited(t, proposal)

	full := decisions.marks(t, invitation.InvitationID)
	require.ElementsMatch(t, []uuid.UUID{leaving.id, departing.id}, full.RemovedConfirmed.Val)

	confirming := func(removed ...uuid.UUID) *vaultservice.AcceptBody {
		body := *full
		body.RemovedConfirmed = null.From(removed)

		return &body
	}

	for _, body := range []*vaultservice.AcceptBody{
		confirming(), confirming(leaving.id), confirming(leaving.id, leaving.id),
		confirming(leaving.id, departing.id, kept.id),
		confirming(leaving.id, departing.id, live.self.id), confirming(departing.id, uuid.Must(uuid.NewV7())),
	} {
		live.requireRefusedUnsigned(t, decisions, errorz.InvitationMarksMissing, func() error {
			_, err := decisions.accept(t.Context(), invitation.InvitationID, body)

			return err
		})
	}

	_, err := decisions.accept(t.Context(), invitation.InvitationID, confirming(departing.id, leaving.id, departing.id))
	require.NoError(t, err, "the removed participants are a set")
	require.Len(t, live.memory(t, vaultID).LiveAcceptances(), 1)
}

// The hash confirmed is compared with the hash of the at-risk list the node
// computes in the deciding transaction: nothing the hub sent names the
// accounts, so the empty list's hash is refused where an account is at risk,
// and the hash of a list naming an account where none loses signing is
// refused too. The audited marks carry the hash that was confirmed.
func TestAcceptanceRequiresTheAtRiskHashEvenWhenTheHubNamedNone(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	member := live.memberVault(t)
	newcomer := live.holder(t)
	next := successor(t, member.first, live.now, map[uuid.UUID]chainHolder{member.c.id: newcomer})
	live.invited(t, next)
	require.NoError(t, live.makeFinal(t, live.entry(t, next)))

	onFirst := live.account(t, member.vaultID, member.first.Hash())
	losing := live.invited(t, successor(t, next, live.now, map[uuid.UUID]chainHolder{member.b.id: live.holder(t)}))
	keeping := live.invited(t,
		successor(t, next, live.now.Add(time.Second), map[uuid.UUID]chainHolder{newcomer.id: live.holder(t)}))

	confirming := func(id ids.InvitationID, list []vault.AtRisk) *vaultservice.AcceptBody {
		body := decisions.marks(t, id)
		body.AtRiskHash = null.From(vault.AtRiskHash(list))

		return body
	}

	other := ids.AccountID(uuid.Must(uuid.NewV7()))

	for _, attempt := range []struct {
		invitation ids.InvitationID
		list       []vault.AtRisk
	}{
		{losing.InvitationID, nil},
		{losing.InvitationID, atRisk([]ids.AccountID{onFirst, other}, nil)},
		{losing.InvitationID, atRisk(nil, []ids.AccountID{onFirst})},
		{losing.InvitationID, atRisk([]ids.AccountID{other}, nil)},
		{keeping.InvitationID, atRisk([]ids.AccountID{onFirst}, nil)},
		{keeping.InvitationID, nil},
	} {
		body := confirming(attempt.invitation, attempt.list)
		live.requireRefusedUnsigned(t, decisions, errorz.InvitationAccountsUnconfirmed, func() error {
			_, err := decisions.accept(t.Context(), attempt.invitation, body)

			return err
		})
	}

	confirmed := vault.AtRiskHash(atRisk([]ids.AccountID{onFirst}, nil))
	require.Equal(t, confirmed, decisions.invitation(t, losing.InvitationID).AccountsAtRiskHash)
	require.Equal(t, vault.AtRiskHash(atRisk(nil, []ids.AccountID{onFirst})),
		decisions.invitation(t, keeping.InvitationID).AccountsAtRiskHash,
		"the account keeps signing there and loses restorability")

	_, err := decisions.accept(t.Context(), losing.InvitationID,
		confirming(losing.InvitationID, atRisk([]ids.AccountID{onFirst}, nil)))
	require.NoError(t, err)

	stored := live.invitationOf(t, losing.VaultHash).Manager
	require.Contains(t, live.eventsOf(t, member.vaultID), event(audit.EventTypeVaultVersionAccepted,
		vault.AcceptanceMarks{
			VersionHash: losing.VaultHash, NewHolders: true,
			Removed: []ids.SignerID{member.b.signerID()}, AtRiskHash: confirmed,
		}.Digest(stored.ArtifactHash), member.vaultID), "the hash confirmed is in the audited marks")
}

// The managers accept a later version by the hash of the at-risk list they
// read. A missing hash is a missing mark; another hash is refused. A round
// confirmed after they read the invitation shrinks the list: the hash they
// read is refused, even when the round is confirmed after the acceptance was
// signed and before it is stored, and the hash of the list read again is
// accepted.
func TestAcceptConfirmsByTheAtRiskHash(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	kept, leaving, staying := live.holder(t), live.holder(t), live.holder(t)
	first := live.firstVersion(t, live.self, kept, leaving, staying)
	vaultID := live.acceptedVault(t, first)
	accountIDs := live.accountsOn(t, vaultID, first.Hash(), 2)
	invitation := live.invited(t,
		successor(t, first, live.now, map[uuid.UUID]chainHolder{leaving.id: live.holder(t)}))

	read := decisions.marks(t, invitation.InvitationID)
	require.Equal(t, vault.AtRiskHash(atRisk(nil, accountIDs)), read.AtRiskHash.Val)

	missing := *read
	missing.AtRiskHash = null.Null[string]{}
	live.requireRefusedUnsigned(t, decisions, errorz.InvitationMarksMissing, func() error {
		_, err := decisions.accept(t.Context(), invitation.InvitationID, &missing)

		return err
	})

	another := *read
	another.AtRiskHash = null.From(emptyAtRiskHash)
	live.requireRefusedUnsigned(t, decisions, errorz.InvitationAccountsUnconfirmed, func() error {
		_, err := decisions.accept(t.Context(), invitation.InvitationID, &another)

		return err
	})

	for _, holder := range []chainHolder{kept, staying} {
		holdsIssues(t, live.owner, vaultID, holder.signerID(), live.now, 1)
	}

	restored := func(accountID ids.AccountID) {
		confirmRound(t, live.owner, roundOf{
			account: accountID, version: first, seats: []string{seatOf(t, first, leaving.id)},
		}, live.now)
	}

	restored(accountIDs[0])
	live.requireRefusedUnsigned(t, decisions, errorz.InvitationAccountsUnconfirmed, func() error {
		_, err := decisions.accept(t.Context(), invitation.InvitationID, read)

		return err
	})

	reread := decisions.marks(t, invitation.InvitationID)
	require.Equal(t, vault.AtRiskHash(atRisk(nil, accountIDs[1:])), reread.AtRiskHash.Val,
		"the leaving seat's copy opens under the two holders that stay")

	decisions.identity.afterSign = func() { restored(accountIDs[1]) }
	before := live.snapshot(t)

	_, err := decisions.accept(t.Context(), invitation.InvitationID, reread)
	require.ErrorIs(t, err, errorz.InvitationAccountsUnconfirmed)
	require.Equal(t, 1, decisions.identity.calls(), "the list changed after the acceptance was signed")
	require.Equal(t, before, live.snapshot(t), "a signature made for a list that no longer holds is stored")

	decisions.identity.afterSign = nil

	final := decisions.marks(t, invitation.InvitationID)
	require.Equal(t, emptyAtRiskHash, final.AtRiskHash.Val)

	answer, err := decisions.accept(t.Context(), invitation.InvitationID, final)
	require.NoError(t, err)
	require.Equal(t, "accepted", answer.State)
	require.Equal(t, emptyAtRiskHash, answer.AccountsAtRiskHash)
}

// With nothing at risk the acceptance still names the at-risk list, by the
// empty list's hash.
func TestAcceptingWithNothingAtRiskNeedsTheEmptyListHash(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	member := live.memberVault(t)
	proposal := successor(t, member.first, live.now, map[uuid.UUID]chainHolder{member.c.id: live.holder(t)})
	invitation := live.invited(t, proposal)

	body := decisions.marks(t, invitation.InvitationID)
	require.Equal(t, "sha256:600e751dd64f1f3fb86ae9bd0d54e3a6a1762af31d15567898830b4adbe60b4b", body.AtRiskHash.Val)

	unnamed := *body
	unnamed.AtRiskHash = null.Null[string]{}
	live.requireRefusedUnsigned(t, decisions, errorz.InvitationMarksMissing, func() error {
		_, err := decisions.accept(t.Context(), invitation.InvitationID, &unnamed)

		return err
	})

	_, err := decisions.accept(t.Context(), invitation.InvitationID, body)
	require.NoError(t, err)

	stored := live.invitationOf(t, proposal.Hash()).Manager
	require.Equal(t, []string{event(audit.EventTypeVaultVersionAccepted, vault.AcceptanceMarks{
		VersionHash: proposal.Hash(), NewHolders: true, Removed: []ids.SignerID{member.c.signerID()},
		AtRiskHash: "sha256:600e751dd64f1f3fb86ae9bd0d54e3a6a1762af31d15567898830b4adbe60b4b",
	}.Digest(stored.ArtifactHash), member.vaultID)}, live.eventsOf(t, member.vaultID))
}

// Tens of thousands of accounts at risk are read in one invitation and
// accepted by their hash: the read lists every id, and the acceptance names
// them in a body far under the API's request bound.
func TestAnInvitationWithThirtyThousandAccountsAtRiskIsAccepted(t *testing.T) {
	t.Parallel()

	const accounts = 30_000

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	member := live.memberVault(t)
	stored := live.accountsOn(t, member.vaultID, member.first.Hash(), accounts)
	invitation := live.invited(t,
		successor(t, member.first, live.now, map[uuid.UUID]chainHolder{member.c.id: live.holder(t)}))

	shown := decisions.invitation(t, invitation.InvitationID)
	require.Len(t, shown.AccountsLosingRestorability, accounts)
	require.Equal(t, accountsUUIDs(stored...), shown.AccountsLosingRestorability)
	require.Equal(t, vault.AtRiskHash(atRisk(nil, stored)), shown.AccountsAtRiskHash)

	body := decisions.marks(t, invitation.InvitationID)

	wire, err := json.Marshal(map[string]any{
		"version_hash_confirmed": body.VersionHashConfirmed, "new_holders_confirmed": body.NewHoldersConfirmed,
		"removed_participants_confirmed": body.RemovedConfirmed.Val, "accounts_at_risk_hash": body.AtRiskHash.Val,
	})
	require.NoError(t, err)
	require.Less(t, len(wire), requestBound)

	answer, err := decisions.accept(t.Context(), invitation.InvitationID, body)
	require.NoError(t, err)
	require.Equal(t, "accepted", answer.State)
	require.Len(t, answer.AccountsLosingRestorability, accounts)
}

// The first look of an acceptance reads the accounts at risk in one
// consistent read, as a read of the invitation does: the confirmed rounds a
// worker's retention removes meanwhile are never seen half gone. The
// judgement under the lock reads them in its own unit.
func TestTheFirstLookOfAnAcceptanceReadsTheAccountsAtRiskInOneSnapshot(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	member := live.memberVault(t)
	live.accountsOn(t, member.vaultID, member.first.Hash(), 1)
	invitation := live.invited(t,
		successor(t, member.first, live.now, map[uuid.UUID]chainHolder{member.c.id: live.holder(t)}))
	body := live.decisions(t, nil).marks(t, invitation.InvitationID)

	facts := &snapshotFacts{BackupFacts: backuptest.StoredFacts(live.apiHandle(t, 2))}
	decisions := live.decisionsManaged(t, nil, facts, func(manager vaultservice.Manager) vaultservice.Manager {
		return markingManager{Manager: manager}
	})

	_, err := decisions.accept(t.Context(), invitation.InvitationID, body)
	require.NoError(t, err)
	require.Equal(t, []bool{true, false}, facts.reads(),
		"the first look did not read the confirmed rounds in a consistent read")
}

// markingManager marks the context of every consistent read it opens.
type markingManager struct {
	vaultservice.Manager
}

type consistentReadKey struct{}

func (m markingManager) DoConsistentRead(ctx context.Context, fn func(context.Context) error) error {
	return m.Manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		return fn(context.WithValue(ctx, consistentReadKey{}, true))
	})
}

// snapshotFacts records, for each read of the confirmed rounds, whether it
// ran inside a consistent read.
type snapshotFacts struct {
	vaultservice.BackupFacts

	mu      sync.Mutex
	insides []bool
}

func (f *snapshotFacts) ConfirmedRounds(ctx context.Context, vaultID ids.VaultID) ([]backup.ConfirmedRound, error) {
	inside, marked := ctx.Value(consistentReadKey{}).(bool)

	f.mu.Lock()
	f.insides = append(f.insides, marked && inside)
	f.mu.Unlock()

	return f.BackupFacts.ConfirmedRounds(ctx, vaultID)
}

func (f *snapshotFacts) reads() []bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]bool(nil), f.insides...)
}

// A page of the invitation list that shows five later versions of one vault
// with thirty thousand accounts, each with a confirmed round, is read, and
// so is one of the invitations; the test logs how long each read takes and
// asserts no time, since a timing bound would depend on the machine.
func TestAPageOfFiveInvitationsOfALargeVaultIsRead(t *testing.T) {
	t.Parallel()

	const (
		accounts    = 30_000
		invitations = 5
	)

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	kept, leaving, staying := live.holder(t), live.holder(t), live.holder(t)
	first := live.firstVersion(t, live.self, kept, leaving, staying)
	vaultID := live.acceptedVault(t, first)
	stored := live.accountsOn(t, vaultID, first.Hash(), accounts)

	for _, holder := range []chainHolder{kept, staying} {
		holdsIssues(t, live.owner, vaultID, holder.signerID(), live.now, 1)
	}

	confirmRound(t, live.owner, roundOf{
		account: stored[0], version: first, seats: []string{seatOf(t, first, leaving.id)},
	}, live.now)
	copyRounds(t, live.owner, stored[0], stored[1:])

	invited := make([]vault.Invitation, 0, invitations)
	for range invitations {
		invited = append(invited, live.invited(t,
			successor(t, first, live.now, map[uuid.UUID]chainHolder{leaving.id: live.holder(t)})))
	}

	started := time.Now()
	page, err := decisions.service.ListInvitations(t.Context(), decisions.principal, vaultservice.ListDTO{
		Filter:     vaultservice.Filter{States: nil},
		Pagination: vaultservice.Pagination{SortBy: "", Limit: invitations, Page: 1},
	})
	listed := time.Since(started)

	require.NoError(t, err)
	require.Len(t, page.Items, invitations)

	for _, item := range page.Items {
		require.Empty(t, item.AccountsLosingRestorability)
	}

	started = time.Now()
	shown := decisions.invitation(t, invited[0].InvitationID)
	read := time.Since(started)

	require.Empty(t, shown.AccountsLosingRestorability)
	t.Logf("%d accounts with a confirmed round each: a page of %d invitations %s, one read %s",
		accounts, invitations, listed, read)
}

// requestBound is the most bytes the management API reads of a request body.
const requestBound = 1 << 20

// An acceptance whose accounts at risk cannot be computed fails as the
// node's own fault, whichever fact cannot be read -- the accounts, the
// confirmed rounds or the issues the holders still hold: it is never read as
// "no account at risk", and nothing is signed or written.
func TestAnAcceptanceWhoseAccountsCannotBeReadFails(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	member := live.memberVault(t)
	live.accountsOn(t, member.vaultID, member.first.Hash(), 1)
	proposal := successor(t, member.first, live.now, map[uuid.UUID]chainHolder{member.c.id: live.holder(t)})
	invitation := live.invited(t, proposal)
	body := decisions.marks(t, invitation.InvitationID)

	for name, failing := range map[string]*apiDecisions{
		"the accounts":    live.decisions(t, failingAccounts{}),
		"the rounds":      live.decisionsOver(t, nil, failingFacts{roundsFail: true}),
		"the held issues": live.decisionsOver(t, nil, failingFacts{roundsFail: false}),
	} {
		before := live.snapshot(t)

		_, err := failing.accept(t.Context(), invitation.InvitationID, body)
		require.ErrorIs(t, err, errTestDouble, name)

		for _, code := range []*errorz.Error{errorz.InvitationAccountsUnconfirmed, errorz.InvitationMarksMissing} {
			require.NotErrorIs(t, err, code, name)
		}

		require.Zero(t, failing.identity.calls(), name)
		require.Equal(t, before, live.snapshot(t), name)
	}
}

// The deadline is judged again under the vault lock by a fresh reading of
// the clock: a signature made while the window was open is discarded when it
// closed before the decision could be stored. A deadline the sweep has not
// recorded yet is refused before anything is signed.
func TestAcceptanceAfterTheDeadlineIsRefusedUnderTheLock(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	member := live.memberVault(t)
	proposal := successor(t, member.first, live.now.Add(-time.Hour+time.Minute),
		map[uuid.UUID]chainHolder{member.c.id: live.holder(t)})
	invitation := live.invited(t, proposal)
	body := decisions.marks(t, invitation.InvitationID)
	deadline := time.UnixMilli(proposal.ExpiresAtUnixMs).UTC()

	decisions.identity.afterSign = func() { decisions.clock.set(deadline) }
	before := live.snapshot(t)

	_, err := decisions.accept(t.Context(), invitation.InvitationID, body)
	require.ErrorIs(t, err, errorz.InvitationExpired)
	require.Equal(t, 1, decisions.identity.calls(), "the decision was signed while the window was open")
	require.Equal(t, before, live.snapshot(t), "a signature made before the deadline was stored after it")

	decisions.identity.afterSign = nil

	live.requireRefusedUnsigned(t, decisions, errorz.InvitationExpired, func() error {
		_, err := decisions.accept(t.Context(), invitation.InvitationID, body)

		return err
	})
	live.requireRefusedUnsigned(t, decisions, errorz.InvitationExpired, func() error {
		_, err := decisions.reject(t.Context(), invitation.InvitationID)

		return err
	})
}

// The invitation to a vault's first version is decided as it always was:
// with no body, a body is ignored whatever it confirms, a repeat answers the
// stored decision, the other verdict is a conflict, and the restore mark,
// which concerns later versions, does not stop a rejection.
func TestAFirstVersionIsAcceptedWithoutABody(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	bare := live.invitedAt(t, live.now)
	confirmed := live.invitedAt(t, live.now)

	answer, err := decisions.accept(t.Context(), ids.InvitationID(bare), nil)
	require.NoError(t, err)
	require.Equal(t, "accepted", answer.State)
	require.Equal(t, "vault", answer.Kind)
	require.Equal(t, vault.StateAccepted, live.vault(t, bare).State)

	_, err = decisions.accept(t.Context(), ids.InvitationID(confirmed), &vaultservice.AcceptBody{
		VersionHashConfirmed: hashOf("not this vault"), NewHoldersConfirmed: false,
		RemovedConfirmed: null.From([]uuid.UUID{uuid.Must(uuid.NewV7())}), AtRiskHash: null.From(hashOf("no list")),
	})
	require.NoError(t, err, "a first version's acceptance reads no confirmation")
	require.Equal(t, vault.StateAccepted, live.vault(t, confirmed).State)

	again, err := decisions.accept(t.Context(), ids.InvitationID(bare), nil)
	require.NoError(t, err)
	require.Equal(t, answer, again)

	_, err = decisions.reject(t.Context(), ids.InvitationID(bare))
	require.ErrorIs(t, err, errorz.VaultDecisionConflict)

	rejected := live.invitedAt(t, live.now)
	live.markRestored(t, rejected)
	answer, err = decisions.reject(t.Context(), ids.InvitationID(rejected))
	require.NoError(t, err)
	require.Equal(t, "rejected", answer.State)
	require.Equal(t, 3, decisions.identity.calls())
}

// A node joining a vault accepts a proposal only on the lineage it stored
// for it, rebuilt from storage and verified again: an entry of that lineage
// altered in storage makes the proposal one it can no longer take. Once its
// managers accept, the vault holds a decision: it is no longer counted among
// the undecided joining vaults, its first version stays as it is, and the
// audit event names the vault. The vault stays joining until the version is
// final.
func TestANewcomerAcceptanceReverifiesItsLineage(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	intact := live.newcomer(t)
	altered := live.newcomer(t)
	require.Equal(t, 2, live.undecidedJoiningVaults(t))

	alteredInvitation := live.invitationOf(t, altered.proposal.Hash())
	alteredBody := decisions.marks(t, alteredInvitation.InvitationID)

	_, err := live.owner.Client(t.Context()).Exec(t.Context(),
		`UPDATE vault_versions SET entry_canonical = $1 WHERE vault_hash = $2`,
		rootEntry(altered.v1).Canonical(), altered.v1.Hash())
	require.NoError(t, err)

	live.requireRefusedUnsigned(t, decisions, errorz.InvitationWithdrawn, func() error {
		_, err := decisions.accept(t.Context(), alteredInvitation.InvitationID, alteredBody)

		return err
	})

	invitation := live.invitationOf(t, intact.proposal.Hash())
	body := decisions.marks(t, invitation.InvitationID)
	require.Equal(t, []uuid.UUID{intact.w.id}, body.RemovedConfirmed.Val)

	_, err = decisions.accept(t.Context(), invitation.InvitationID, body)
	require.NoError(t, err)

	memory := live.memory(t, intact.vaultID)
	require.Equal(t, vault.StateJoining, memory.Vault.State, "the vault joins the chain only when the version is final")
	require.True(t, memory.RootFixed(live.now))
	require.Equal(t, 1, live.undecidedJoiningVaults(t))
	require.Equal(t, map[string][]ids.SignerID{
		intact.proposal.Hash() + " after " + intact.v1.Hash(): signerIDs(intact.x, intact.y, live.self),
	}, acceptedKnown(memory))

	stored := live.invitationOf(t, intact.proposal.Hash()).Manager
	require.Len(t, live.eventsOf(t, intact.vaultID), 1, "the acceptance in a joining vault names the vault")
	require.Equal(t, event(audit.EventTypeVaultVersionAccepted, vault.AcceptanceMarks{
		VersionHash: intact.proposal.Hash(), NewHolders: true, Removed: []ids.SignerID{intact.w.signerID()},
		AtRiskHash: emptyAtRiskHash,
	}.Digest(stored.ArtifactHash), intact.vaultID), live.eventsOf(t, intact.vaultID)[0])
}

// Only an owner decides a later version: anyone else is refused before the
// invitation is looked up or a confirmation read.
func TestOnlyAnOwnerDecidesALaterVersion(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)
	_, operator := businessPrincipal(t, live.owner, live.ownerUnit, "Second")

	member := live.memberVault(t)
	invitation := live.invited(t,
		successor(t, member.first, live.now, map[uuid.UUID]chainHolder{member.c.id: live.holder(t)}))

	for _, id := range []ids.InvitationID{invitation.InvitationID, ids.NewInvitationID()} {
		before := live.snapshot(t)

		_, err := decisions.acceptAs(t.Context(), operator, id, nil)
		require.ErrorIs(t, err, auth.ErrForbidden)

		_, err = decisions.service.RejectInvitation(t.Context(), operator, id)
		require.ErrorIs(t, err, auth.ErrForbidden)
		require.Equal(t, before, live.snapshot(t))
	}

	require.Zero(t, decisions.identity.calls())
}

// Each refusal of a decision on a later version, answered with its code
// before anything is signed and writing nothing.
func TestEachRefusalOfADecisionOnALaterVersion(t *testing.T) {
	t.Parallel()

	type setup func(t *testing.T, live *chainLive, decisions *apiDecisions) (ids.InvitationID, *vaultservice.AcceptBody)

	pending := func(t *testing.T, live *chainLive) (memberVault, vault.Invitation) {
		t.Helper()

		member := live.memberVault(t)
		invitation := live.invited(t,
			successor(t, member.first, live.now, map[uuid.UUID]chainHolder{member.c.id: live.holder(t)}))

		return member, invitation
	}

	type decide func(
		ctx context.Context, decisions *apiDecisions, id ids.InvitationID, body *vaultservice.AcceptBody,
	) error

	var accept decide = func(
		ctx context.Context, decisions *apiDecisions, id ids.InvitationID, body *vaultservice.AcceptBody,
	) error {
		_, err := decisions.accept(ctx, id, body)

		return err
	}

	var reject decide = func(
		ctx context.Context, decisions *apiDecisions, id ids.InvitationID, _ *vaultservice.AcceptBody,
	) error {
		_, err := decisions.reject(ctx, id)

		return err
	}

	cases := []struct {
		name   string
		code   *errorz.Error
		decide decide
		setup  setup
	}{
		{"an unknown id", errorz.InvitationNotFound, accept,
			func(t *testing.T, _ *chainLive, _ *apiDecisions) (ids.InvitationID, *vaultservice.AcceptBody) {
				t.Helper()

				return ids.NewInvitationID(), nil
			}},
		{"the first version of a vault the node is joining", errorz.InvitationNotFound, reject,
			func(t *testing.T, live *chainLive, _ *apiDecisions) (ids.InvitationID, *vaultservice.AcceptBody) {
				t.Helper()

				path := live.newcomer(t)

				return ids.InvitationID(path.vaultID), nil
			}},
		{"a rejection of the node's own evicted for room", errorz.InvitationNotFound, accept,
			func(t *testing.T, live *chainLive, decisions *apiDecisions) (ids.InvitationID, *vaultservice.AcceptBody) {
				t.Helper()

				_, invitation := pending(t, live)
				body := decisions.marks(t, invitation.InvitationID)
				live.nodeRejects(t, invitation)
				live.seed(t, invitation.VaultID, func(ctx context.Context) error {
					client := live.owner.Client(ctx)

					_, err := client.Exec(ctx, `DELETE FROM vault_invitations WHERE vault_hash = $1`,
						invitation.VaultHash)
					if err != nil {
						return err
					}

					_, err = client.Exec(ctx, `DELETE FROM vault_versions WHERE vault_hash = $1`, invitation.VaultHash)

					return err
				})

				return invitation.InvitationID, body
			}},
		{"accepting what the node rejected on its own", errorz.InvitationNotPending, accept,
			func(t *testing.T, live *chainLive, decisions *apiDecisions) (ids.InvitationID, *vaultservice.AcceptBody) {
				t.Helper()

				_, invitation := pending(t, live)
				body := decisions.marks(t, invitation.InvitationID)
				live.nodeRejects(t, invitation)

				return invitation.InvitationID, body
			}},
		{"rejecting what the node rejected on its own", errorz.InvitationNotPending, reject,
			func(t *testing.T, live *chainLive, _ *apiDecisions) (ids.InvitationID, *vaultservice.AcceptBody) {
				t.Helper()

				_, invitation := pending(t, live)
				live.nodeRejects(t, invitation)

				return invitation.InvitationID, nil
			}},
		{"rejecting what the managers accepted", errorz.InvitationNotPending, reject,
			func(t *testing.T, live *chainLive, _ *apiDecisions) (ids.InvitationID, *vaultservice.AcceptBody) {
				t.Helper()

				_, invitation := pending(t, live)
				live.managersAccept(t, invitation)

				return invitation.InvitationID, nil
			}},
		{"a version in force already", errorz.InvitationNotPending, accept,
			func(t *testing.T, live *chainLive, decisions *apiDecisions) (ids.InvitationID, *vaultservice.AcceptBody) {
				t.Helper()

				member := live.memberVault(t)
				proposal := successor(t, member.first, live.now,
					map[uuid.UUID]chainHolder{member.c.id: live.holder(t)})
				invitation := live.invited(t, proposal)
				body := decisions.marks(t, invitation.InvitationID)
				live.seed(t, member.vaultID, func(ctx context.Context) error {
					client := live.owner.Client(ctx)

					_, err := client.Exec(ctx,
						`UPDATE vault_versions SET status = 'final', entry_canonical = $2 WHERE vault_hash = $1`,
						invitation.VaultHash, live.entry(t, proposal).Canonical())
					if err != nil {
						return err
					}

					_, err = client.Exec(ctx, `UPDATE vaults SET final_sequence = 1 WHERE vault_id = $1`,
						member.vaultID.UUID())

					return err
				})

				return invitation.InvitationID, body
			}},
		{"a withdrawn version", errorz.InvitationWithdrawn, accept,
			func(t *testing.T, live *chainLive, decisions *apiDecisions) (ids.InvitationID, *vaultservice.AcceptBody) {
				t.Helper()

				_, invitation := pending(t, live)
				body := decisions.marks(t, invitation.InvitationID)
				live.seed(t, invitation.VaultID, func(ctx context.Context) error {
					_, err := postgres.NewVaultVersionRepo(live.owner).
						SetVersionStatus(ctx, invitation.VaultID, invitation.VaultHash,
							vault.VersionStatusWithdrawn, null.From(vault.WithdrawalCauseRejected), nil, live.now)

					return err
				})

				return invitation.InvitationID, body
			}},
		{"rejecting a withdrawn version", errorz.InvitationWithdrawn, reject,
			func(t *testing.T, live *chainLive, _ *apiDecisions) (ids.InvitationID, *vaultservice.AcceptBody) {
				t.Helper()

				_, invitation := pending(t, live)
				live.seed(t, invitation.VaultID, func(ctx context.Context) error {
					_, err := postgres.NewVaultVersionRepo(live.owner).
						SetVersionStatus(ctx, invitation.VaultID, invitation.VaultHash,
							vault.VersionStatusWithdrawn, null.From(vault.WithdrawalCauseSiblingFinal), nil, live.now)

					return err
				})

				return invitation.InvitationID, nil
			}},
		{"a vault the node gave up its seat in", errorz.InvitationWithdrawn, reject,
			func(t *testing.T, live *chainLive, _ *apiDecisions) (ids.InvitationID, *vaultservice.AcceptBody) {
				t.Helper()

				member, invitation := pending(t, live)
				live.seed(t, member.vaultID, func(ctx context.Context) error {
					_, err := postgres.NewVaultRepo(live.owner).SetMembership(ctx, member.vaultID,
						vault.MembershipReplaced, live.now)

					return err
				})

				return invitation.InvitationID, nil
			}},
		{"a vault with a recorded conflict", errorz.InvitationWithdrawn, accept,
			func(t *testing.T, live *chainLive, decisions *apiDecisions) (ids.InvitationID, *vaultservice.AcceptBody) {
				t.Helper()

				member, invitation := pending(t, live)
				body := decisions.marks(t, invitation.InvitationID)
				live.seed(t, member.vaultID, func(ctx context.Context) error {
					own := rootEntry(member.first)
					other := rootEntry(live.firstVersionOf(t, member.vaultID.UUID(), live.self, live.holder(t)))
					_, err := postgres.NewVaultVersionRepo(live.owner).InsertConflict(ctx, member.vaultID,
						vault.Conflict{
							OwnVaultHash: own.Manifest.Hash(), ConflictingVaultHash: other.Manifest.Hash(),
							Own: own, Conflicting: other, RecordedAt: live.now,
						})

					return err
				})

				return invitation.InvitationID, body
			}},
		{"an invitation marked expired", errorz.InvitationExpired, reject,
			func(t *testing.T, live *chainLive, _ *apiDecisions) (ids.InvitationID, *vaultservice.AcceptBody) {
				t.Helper()

				_, invitation := pending(t, live)
				live.seed(t, invitation.VaultID, func(ctx context.Context) error {
					_, err := postgres.NewVaultVersionRepo(live.owner).MarkExpired(ctx, invitation.VaultID,
						invitation.VaultHash, live.now)

					return err
				})

				return invitation.InvitationID, nil
			}},
		{"accepting an invitation marked expired", errorz.InvitationExpired, accept,
			func(t *testing.T, live *chainLive, decisions *apiDecisions) (ids.InvitationID, *vaultservice.AcceptBody) {
				t.Helper()

				_, invitation := pending(t, live)
				body := decisions.marks(t, invitation.InvitationID)
				live.seed(t, invitation.VaultID, func(ctx context.Context) error {
					_, err := postgres.NewVaultVersionRepo(live.owner).MarkExpired(ctx, invitation.VaultID,
						invitation.VaultHash, live.now)

					return err
				})

				return invitation.InvitationID, body
			}},
		{"accepting in a vault the node gave up its seat in", errorz.InvitationWithdrawn, accept,
			func(t *testing.T, live *chainLive, decisions *apiDecisions) (ids.InvitationID, *vaultservice.AcceptBody) {
				t.Helper()

				member, invitation := pending(t, live)
				body := decisions.marks(t, invitation.InvitationID)
				live.seed(t, member.vaultID, func(ctx context.Context) error {
					_, err := postgres.NewVaultRepo(live.owner).SetMembership(ctx, member.vaultID,
						vault.MembershipReplaced, live.now)

					return err
				})

				return invitation.InvitationID, body
			}},
		{"a deadline the sweep has not recorded", errorz.InvitationExpired, accept,
			func(t *testing.T, live *chainLive, decisions *apiDecisions) (ids.InvitationID, *vaultservice.AcceptBody) {
				t.Helper()

				_, invitation := pending(t, live)
				body := decisions.marks(t, invitation.InvitationID)
				decisions.clock.set(invitation.ExpiresAt)

				return invitation.InvitationID, body
			}},
		{"a live acceptance of a sibling", errorz.InvitationSiblingLive, accept,
			func(t *testing.T, live *chainLive, decisions *apiDecisions) (ids.InvitationID, *vaultservice.AcceptBody) {
				t.Helper()

				member, sibling := pending(t, live)
				invitation := live.invited(t, successor(t, member.first, live.now.Add(time.Second),
					map[uuid.UUID]chainHolder{member.b.id: live.holder(t)}))
				body := decisions.marks(t, invitation.InvitationID)
				live.managersAccept(t, sibling)

				return invitation.InvitationID, body
			}},
		{"a removal record on the same previous version", errorz.InvitationSiblingLive, accept,
			func(t *testing.T, live *chainLive, decisions *apiDecisions) (ids.InvitationID, *vaultservice.AcceptBody) {
				t.Helper()

				member, invitation := pending(t, live)
				body := decisions.marks(t, invitation.InvitationID)
				removing := successor(t, member.first, live.now.Add(time.Second),
					map[uuid.UUID]chainHolder{member.a.id: live.holder(t)})
				live.stored(t, removing, vault.VersionStatusRemovalOffer)
				live.seed(t, member.vaultID, func(ctx context.Context) error {
					_, err := postgres.NewVaultVersionRepo(live.owner).InsertRemovalRecord(ctx, member.vaultID,
						vault.RemovalRecord{
							PreviousVaultHash: member.first.Hash(), RemovingVaultHash: removing.Hash(),
							RecordedAt: live.now,
						})

					return err
				})

				return invitation.InvitationID, body
			}},
		{"a vault marked restored", errorz.VaultRestoredFromBackup, accept,
			func(t *testing.T, live *chainLive, decisions *apiDecisions) (ids.InvitationID, *vaultservice.AcceptBody) {
				t.Helper()

				member, invitation := pending(t, live)
				body := decisions.marks(t, invitation.InvitationID)
				live.markRestored(t, member.vaultID)

				return invitation.InvitationID, body
			}},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			live := newChainLive(t)
			decisions := live.decisions(t, nil)
			id, body := testCase.setup(t, live, decisions)

			live.requireRefusedUnsigned(t, decisions, testCase.code, func() error {
				return testCase.decide(t.Context(), decisions, id, body)
			})
		})
	}
}

// acceptedByHash keeps this node's own acceptance of the version known only
// by its hash, as the node keeps one a hub returned after a restore.
func (l *chainLive) acceptedByHash(t *testing.T, invitation vault.Invitation) {
	t.Helper()

	sequence := l.invitationVersion(t, invitation).Sequence

	l.seed(t, invitation.VaultID, func(ctx context.Context) error {
		return postgres.NewVaultVersionRepo(l.owner).InsertHashOnly(ctx, invitation.VaultID, vault.HashOnly{
			VaultHash: invitation.VaultHash, Sequence: null.From(sequence),
		}, []byte("the node's acceptance of "+invitation.VaultHash), l.now)
	})
}

func (l *chainLive) invitationVersion(t *testing.T, invitation vault.Invitation) vault.Version {
	t.Helper()

	version, found := storedVersionOf(l.memory(t, invitation.VaultID), invitation.VaultHash)
	require.True(t, found)

	return version
}

func (l *chainLive) clearRestored(t *testing.T, vaultID ids.VaultID) {
	t.Helper()

	l.seed(t, vaultID, func(ctx context.Context) error {
		affected, err := postgres.NewVaultRepo(l.owner).SetRestoredFromBackup(ctx, vaultID, false, l.now)
		require.Equal(t, int64(1), affected)

		return err
	})
}

// A node restored from a backup may have signed decisions it no longer
// remembers, and a hub may withhold the node's own acceptance of a version:
// in a vault marked restored the managers reject nothing, and a version the
// node holds its own acceptance of, if only by hash, is decided and cannot
// be rejected once the mark is cleared. Neither is signed.
func TestARejectionIsRefusedInARestoredVaultAndOnAVersionTheNodeAccepted(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	member := live.memberVault(t)
	restoredOnly := live.invited(t,
		successor(t, member.first, live.now, map[uuid.UUID]chainHolder{member.c.id: live.holder(t)}))
	accepted := live.invited(t, successor(t, member.first, live.now.Add(time.Second),
		map[uuid.UUID]chainHolder{member.b.id: live.holder(t)}))

	live.markRestored(t, member.vaultID)
	live.acceptedByHash(t, accepted)

	for _, invitation := range []vault.Invitation{restoredOnly, accepted} {
		live.requireRefusedUnsigned(t, decisions, errorz.VaultRestoredFromBackup, func() error {
			_, err := decisions.reject(t.Context(), invitation.InvitationID)

			return err
		})
	}

	live.clearRestored(t, member.vaultID)

	live.requireRefusedUnsigned(t, decisions, errorz.InvitationNotPending, func() error {
		_, err := decisions.reject(t.Context(), accepted.InvitationID)

		return err
	})
	require.Zero(t, decisions.identity.calls())

	_, err := decisions.reject(t.Context(), restoredOnly.InvitationID)
	require.NoError(t, err, "once the mark is cleared, a version the node never accepted may be rejected")
}

// The restore mark, or the node's own acceptance of the version, may appear
// while the managers' rejection is being signed: the rejection is judged
// again under the vault lock, and its signature is discarded.
func TestARejectionSignedBeforeTheVaultMovedIsDiscarded(t *testing.T) {
	t.Parallel()

	for name, testCase := range map[string]struct {
		code   *errorz.Error
		change func(*testing.T, *chainLive, memberVault, vault.Invitation)
	}{
		"the vault marked restored": {errorz.VaultRestoredFromBackup,
			func(t *testing.T, live *chainLive, member memberVault, _ vault.Invitation) {
				t.Helper()
				live.markRestored(t, member.vaultID)
			}},
		"the node's own acceptance by hash": {errorz.InvitationNotPending,
			func(t *testing.T, live *chainLive, _ memberVault, invitation vault.Invitation) {
				t.Helper()
				live.acceptedByHash(t, invitation)
			}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			live := newChainLive(t)
			decisions := live.decisions(t, nil)

			member := live.memberVault(t)
			invitation := live.invited(t,
				successor(t, member.first, live.now, map[uuid.UUID]chainHolder{member.c.id: live.holder(t)}))

			decisions.identity.afterSign = func() { testCase.change(t, live, member, invitation) }

			_, err := decisions.reject(t.Context(), invitation.InvitationID)
			require.ErrorIs(t, err, testCase.code)
			require.Equal(t, 1, decisions.identity.calls(), "the rejection was signed before the vault moved")
			require.Nil(t, live.invitationOf(t, invitation.VaultHash).Manager, "a discarded signature was stored")
			require.Empty(t, live.eventsOf(t, member.vaultID), "a discarded rejection was audited")
		})
	}
}

// A rejection and a revocation never depend on the at-risk list. When the
// list cannot be computed -- a fact cannot be read, or the stored rows do not
// fit the node's memory of the vault -- each is committed with its audit
// event, and the request reports that the read answering it failed, as
// backend.failure: the first answer and a retry carry the same class. An
// acceptance is refused there and commits nothing, also when the list fails
// only under the vault lock, after the acceptance was signed.
func TestARejectionAndARevocationDoNotDependOnTheAtRiskList(t *testing.T) {
	t.Parallel()

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	// poisoned leaves the vault's at-risk list uncomputable for failing.
	for name, poisoned := range map[string]func(vaultID ids.VaultID) *apiDecisions{
		"a fact cannot be read": func(ids.VaultID) *apiDecisions {
			return live.decisionsOver(t, nil, failingFacts{roundsFail: true})
		},
		"the stored rows do not fit the memory": func(vaultID ids.VaultID) *apiDecisions {
			live.accountsOn(t, vaultID, hashOf("a version this node does not hold"), 1)

			return decisions
		},
	} {
		member := live.memberVault(t)
		accepting := live.invited(t,
			successor(t, member.first, live.now, map[uuid.UUID]chainHolder{member.c.id: live.holder(t)}))
		rejecting := live.invited(t, successor(t, member.first, live.now.Add(time.Second),
			map[uuid.UUID]chainHolder{member.b.id: live.holder(t)}))
		body := decisions.marks(t, accepting.InvitationID)
		failing := poisoned(member.vaultID)

		before, signed := live.snapshot(t), failing.identity.calls()

		_, err := failing.accept(t.Context(), accepting.InvitationID, body)
		require.Error(t, err, name)
		require.Equal(t, signed, failing.identity.calls(), "%s: a refused acceptance was signed", name)
		require.Equal(t, before, live.snapshot(t), "%s: a refused acceptance wrote something", name)

		_, err = failing.reject(t.Context(), rejecting.InvitationID)
		requireCommittedAnswerFailed(t, err, func() error {
			_, retryErr := failing.reject(t.Context(), rejecting.InvitationID)

			return retryErr
		}, name)

		stored := live.invitationOf(t, rejecting.VaultHash)
		require.Equal(t, vault.InvitationStateRejected, stored.State, name)
		require.Contains(t, live.eventsOf(t, member.vaultID),
			event(audit.EventTypeVaultVersionRejected, stored.Manager.ArtifactHash, member.vaultID), name)
	}

	for name, poisoned := range map[string]func(vaultID ids.VaultID) *apiDecisions{
		"a fact cannot be read": func(ids.VaultID) *apiDecisions {
			return live.decisionsOver(t, nil, failingFacts{roundsFail: false})
		},
		"the stored rows do not fit the memory": func(vaultID ids.VaultID) *apiDecisions {
			live.accountsOn(t, vaultID, hashOf("another version this node does not hold"), 1)

			return live.decisions(t, nil)
		},
	} {
		decisions.clock.set(live.now)
		run := live.revocable(t, decisions)
		failing := poisoned(run.member.vaultID)
		failing.clock.set(decisions.clock.Now())

		_, err := failing.revoke(t.Context(), run.invitation.InvitationID, true)
		requireCommittedAnswerFailed(t, err, func() error {
			_, retryErr := failing.revoke(t.Context(), run.invitation.InvitationID, true)

			return retryErr
		}, name)

		stored := live.invitationOf(t, run.next.Hash())
		require.NotNil(t, stored.Revocation, "%s: the revocation is not stored", name)
		require.Contains(t, live.eventsOf(t, run.member.vaultID),
			event(audit.EventTypeVaultVersionRevoked, stored.Revocation.ArtifactHash, run.member.vaultID), name)
	}

	member := live.memberVault(t)
	invitation := live.invited(t,
		successor(t, member.first, live.now, map[uuid.UUID]chainHolder{member.c.id: live.holder(t)}))
	body := decisions.marks(t, invitation.InvitationID)
	unlockedOnly := &readableOnce{facts: backuptest.StoredFacts(live.apiHandle(t, 2))}
	failing := live.decisionsOver(t, nil, unlockedOnly)
	before := live.snapshot(t)

	_, err := failing.accept(t.Context(), invitation.InvitationID, body)
	require.ErrorIs(t, err, errTestDouble)
	require.Equal(t, int32(2), unlockedOnly.reads.Load(), "the list was not judged again under the lock")
	require.Equal(t, 1, failing.identity.calls(), "the acceptance was signed before the lock")
	require.Equal(t, before, live.snapshot(t), "a signature made for a list that failed under the lock is stored")
	require.Equal(t, vault.InvitationStatePending, live.invitationOf(t, invitation.VaultHash).State)
}

// requireCommittedAnswerFailed checks that a decision committed but not
// read back is answered as backend.failure, and that a retry is answered with
// the same class.
func requireCommittedAnswerFailed(t *testing.T, first error, retry func() error, name string) {
	t.Helper()

	require.ErrorIs(t, first, errorz.BackendFailure, name)

	again := retry()
	require.ErrorIs(t, again, errorz.BackendFailure, name)
	require.Equal(t, errorz.Resolve(first), errorz.Resolve(again), "%s: a retry answers another class", name)
}

// readableOnce is the backup tables when their rounds can be read once, by
// the unlocked judgement of an acceptance, and fail every later read.
type readableOnce struct {
	facts vaultservice.BackupFacts
	reads atomic.Int32
}

func (r *readableOnce) ConfirmedRounds(ctx context.Context, vaultID ids.VaultID) ([]backup.ConfirmedRound, error) {
	if r.reads.Add(1) > 1 {
		return nil, errTestDouble
	}

	return r.facts.ConfirmedRounds(ctx, vaultID)
}

func (r *readableOnce) HeldIssues(
	ctx context.Context, vaultID ids.VaultID, self ids.SignerID,
) (backup.HeldIssues, error) {
	return r.facts.HeldIssues(ctx, vaultID, self)
}

// Tens of thousands of accounts, each with a confirmed round that holds a
// copy of the leaving seat, are judged in bulk: every account stays
// restorable, the list is empty, and the version is accepted by the empty
// list's hash. The test logs how long one read and one acceptance take.
func TestThirtyThousandAccountsWithConfirmedRoundsAreJudgedInBulk(t *testing.T) {
	t.Parallel()

	const accounts = 30_000

	live := newChainLive(t)
	decisions := live.decisions(t, nil)

	kept, leaving, staying := live.holder(t), live.holder(t), live.holder(t)
	first := live.firstVersion(t, live.self, kept, leaving, staying)
	vaultID := live.acceptedVault(t, first)
	stored := live.accountsOn(t, vaultID, first.Hash(), accounts)

	for _, holder := range []chainHolder{kept, staying} {
		holdsIssues(t, live.owner, vaultID, holder.signerID(), live.now, 1)
	}

	confirmRound(t, live.owner, roundOf{
		account: stored[0], version: first, seats: []string{seatOf(t, first, leaving.id)},
	}, live.now)
	copyRounds(t, live.owner, stored[0], stored[1:])

	invitation := live.invited(t,
		successor(t, first, live.now, map[uuid.UUID]chainHolder{leaving.id: live.holder(t)}))

	started := time.Now()
	shown := decisions.invitation(t, invitation.InvitationID)
	read := time.Since(started)

	require.Empty(t, shown.AccountsLosingSigning)
	require.Empty(t, shown.AccountsLosingRestorability, "every account's leaving seat has a copy that opens")
	require.Equal(t, emptyAtRiskHash, shown.AccountsAtRiskHash)

	body := decisions.marks(t, invitation.InvitationID)

	started = time.Now()
	answer, err := decisions.accept(t.Context(), invitation.InvitationID, body)
	accepted := time.Since(started)

	require.NoError(t, err)
	require.Equal(t, "accepted", answer.State)
	t.Logf("%d accounts with a confirmed round each: one read %s, one acceptance %s", accounts, read, accepted)
}

// copyRounds gives every account in to the confirmed rounds of from, with
// their key sets and copies, in one statement per table: what the signer
// process stores for each of them, written at once. Every copied round keeps
// from's certificate hash and the bytes of its attestation and result, so
// the rounds of two accounts name one certificate. That does not matter here:
// every account in to is one the node holds, so its own version comes from
// its account row, and the restorability read reads neither the certificate
// of a held account's round nor any attestation.
func copyRounds(t *testing.T, owner postgres.Handle, from ids.AccountID, to []ids.AccountID) {
	t.Helper()

	accountIDs := make([]string, 0, len(to))
	for _, accountID := range to {
		accountIDs = append(accountIDs, accountID.String())
	}

	require.NoError(t, postgres.NewManager(owner).Do(t.Context(), func(ctx context.Context) error {
		for _, table := range []string{"backup_accounts", "backup_rounds", "backup_round_keys", "backup_copies"} {
			_, err := owner.TxClient(ctx).Exec(ctx, `INSERT INTO `+table+`
				SELECT (jsonb_populate_record(NULL::`+table+`,
					to_jsonb(stored) || jsonb_build_object('account_id', target.id))).*
				FROM `+table+` AS stored, unnest($2::text[]) AS target(id)
				WHERE stored.account_id = $1`, from.UUID(), accountIDs)
			if err != nil {
				return err
			}
		}

		return nil
	}))
}
