package announcementresponder_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// attemptID mints a fresh Hub-style attempt identifier for one test case.
func attemptID(t *testing.T) ids.AttemptID {
	t.Helper()

	return ids.AttemptID(uuid.New())
}

// The first announcement of a vault manifest persists exactly what the Hub
// said and says nothing back, because nobody has decided yet.
func TestControlVaultInvitationPersistsTheAnnouncedManifestAndAnswersNothing(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	self.vaults.value = sample.vaultRow(vault.StateInvited)

	frame := self.announce(t, sample.vaultControl())

	require.Nil(t, frame, "an undecided vault was answered")

	require.Len(t, self.vaults.announced, 1)
	require.Equal(t, sample.vaultManifest.Canonical(), self.vaults.announced[0].Canonical(),
		"the announced manifest is not the exact bytes the Hub sent")
	require.Empty(t, self.evidence.recorded, "an ordinary first receipt recorded a security event")
}

// A re-announcement answers with the exact bytes the manager's decision was
// committed as. Nothing is signed and nothing is rebuilt.
func TestControlVaultInvitationResendsTheStoredDecisionByteForByte(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)

	stored := sample.vaultRow(vault.StateAccepted)
	stored.Acceptance = storedVaultAcceptance([]byte("the exact acceptance"), []byte("the exact signature"))
	self.vaults.value = stored

	first := self.announce(t, sample.vaultControl())
	second := self.announce(t, sample.vaultControl())

	for _, frame := range []*pairing.SignerFrame{first, second} {
		response := requireResponse(t, frame, pairing.ResponseVaultAcceptance)
		require.Equal(t, []byte("the exact acceptance"), response.Artifact.Canonical)
		require.Equal(t, []byte("the exact signature"), response.Artifact.IdentitySignature)
	}

	require.Equal(t, first.Response.Artifact, second.Response.Artifact,
		"the same stored decision was answered with two different byte strings")
}

// Reuse of one vault identifier with DIFFERENT canonical bytes is a protocol
// and security failure: it is recorded in the append-only chain and answered,
// never treated as a benign duplicate.
func TestControlVaultInvitationRefusesOneIdentifierWithDifferentBytesAndRecordsIt(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	self.vaults.err = errWrap(errorz.VaultImmutableMismatch)

	frame := self.announce(t, sample.vaultControl())

	refusal := requireRefusal(t, frame, pairing.ErrorStaleAttempt)
	require.Equal(t, []audit.EventType{audit.EventTypeMismatchDetected}, self.evidence.recorded)

	// A vault is the whole subject: the refusal names it as the local resource
	// and claims nothing about an account, a manifest, an epoch or an attempt,
	// because an invitation establishes none of them.
	requireCorrelation(t, refusal, wireCorrelation{
		accountID: uuid.Nil, manifestHash: "", keyEpoch: nil,
		attemptID: ids.AttemptID{}, resourceID: sample.vaultID,
	})
}

// A storage failure is not a conflict. Nothing goes on the wire, so the
// control stays due and the Hub's next pass is the retry.
func TestControlVaultInvitationLeavesAStorageFailureDueWithoutAnswering(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	self.vaults.err = errStorage

	frame, err := self.worker.Announce(t.Context(), sample.vaultControl(), nil)

	require.Error(t, err)
	require.Nil(t, frame, "a storage failure was answered on the wire")
	require.Empty(t, self.evidence.recorded, "a storage failure was recorded as a security event")
}

// A manifest this signer cannot decode is dropped: it is written nowhere and
// answered with nothing, because the closed V1 vocabulary has no code for it.
func TestControlVaultInvitationDropsAManifestItCannotDecode(t *testing.T) {
	t.Parallel()

	self := newHarness(t)

	control := pairing.Control{
		Class: pairing.ControlVaultInvitation, Canonical: []byte("not an artifact"),
	}

	frame, err := self.worker.Announce(t.Context(), control, nil)

	require.Error(t, err)
	require.Nil(t, frame)
	require.Empty(t, self.vaults.announced)
}

// An access rule whose smallest authorized quorum has one signer is refused
// by vaultservice. The worker forwards that typed refusal without duplicating
// admission policy.
func TestControlVaultInvitationRefusesAManifestNoQuorumCouldSign(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	sample.withAccessRule(t, accessrule.Rule{
		Required: nil, Optional: optionalRoster(sample), Threshold: 1,
	})
	self.vaults.err = errWrap(errorz.VaultAccessRuleInvalid)

	frame, err := self.worker.Announce(t.Context(), sample.vaultControl(), nil)

	require.Error(t, err)
	require.Nil(t, frame, "an unsignable vault was answered")
	require.ErrorIs(t, err, errorz.VaultAccessRuleInvalid)
}

func optionalRoster(f *fixture) []accessrule.SignerID {
	members := make([]accessrule.SignerID, len(f.roster))
	for i, id := range f.roster {
		members[i] = id.UUID()
	}

	return members
}

// errWrap builds a plain wrapped error for a fake port to fail with, so
// errors.Is finds sentinel the way a real service's own error chain would.
func errWrap(sentinel error) error {
	return errors.Join(sentinel, errors.New("fixture: a service refused this input"))
}

// checkAccountManifest's own window check has no owner but workers/announcementresponder,
// and neither does the "does this vault hash belong to a vault this signer
// accepted" comparison: an account manifest naming a vault hash this signer
// holds no accepted row for is refused before accountservice.Admit is ever
// called, so nothing is admitted for a Hub that never delivered a matching
// vault.
func TestAccountManifestForForeignVaultIsRefusedBeforeDKG(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)

	// No accepted vault under this hash at all: a foreign or never-announced
	// vault.
	self.acceptedVaults.byHash = map[string]*vault.Vault{}

	attempt := attemptID(t)
	frame, err := self.worker.Announce(t.Context(), sample.accountManifestControl(attempt), nil)

	require.NoError(t, err)
	refusal := requireRefusal(t, frame, pairing.ErrorStaleAttempt)
	require.Equal(t, attempt, refusal.AttemptID)

	require.Empty(t, self.admissions.started, "an account manifest for a foreign vault reached admission")
}

// The hostile shape the foreign-vault test above could not reach: a manifest
// whose vault hash is the hash of the ZERO vault manifest.
//
// A missing vault row must not be stood in for by artifacts.VaultManifest{}:
// that value has an ordinary, publicly computable hash. A Hub that puts it in an
// account manifest would pass the "does this belong to a vault I accepted"
// comparison against a vault this signer does not hold — and every gate below
// would then run with no vault at all. Nothing is admitted, nothing is adopted, and
// the answer is the same terminal refusal any other unknown vault earns.
func TestAnAccountManifestNamingTheZeroVaultIsRefusedBeforeAdmission(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)

	// No accepted vault at all, and a hash that matches the zero value a missing
	// row must never be compared as.
	self.acceptedVaults.byHash = map[string]*vault.Vault{}
	sample.accountM.VaultHash = artifacts.VaultManifest{}.Hash()
	require.NoError(t, sample.accountM.Validate(),
		"the hostile manifest must be structurally valid; only its vault is unknown")

	// EVERYTHING below the ingress is ready to succeed: the account row, the
	// attempt the adoption would hand back, the key generation and the outcome
	// it would commit. Nothing downstream is stubbed to fail, so the refusal is
	// the only thing that can stop this announcement — and if it stops being
	// the one that does, the assertions below meet a signer that admitted,
	// adopted and generated a key for a vault nobody accepted.
	//
	// Maybe, not Once: the generated mocks assert their expectations on
	// cleanup, and this announcement is supposed to stop at the ingress, so an
	// arming the gate correctly leaves unconsumed must stay silent rather than
	// fail the test for its own success.
	attempt := attemptID(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)
	self.admissions.attempt = sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStatePending)

	dkgResult := workersannouncementresponder.DKGResult{
		Attestation: artifact.Signed{Canonical: []byte("attestation"), IdentitySignature: []byte("sig")},
	}
	self.execution.EXPECT().RunDKG(mock.Anything, mock.Anything).Return(dkgResult, noopRelease, nil).Maybe()
	succeeded := sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStateSucceeded)
	succeeded.ResponseBytes = artifact.SignedResponse(dkgResult.Attestation).Encode()
	self.ceremonies.EXPECT().Succeed(mock.Anything, mock.Anything).Return(succeeded, nil).Maybe()
	self.ceremonies.EXPECT().Begin(mock.Anything, mock.Anything).Return(nil).Maybe()

	frame, err := self.worker.Announce(t.Context(), sample.accountManifestControl(attempt), nil)
	require.NoError(t, err)

	// The state FIRST, and the answer after it. What this signer did is the
	// property that matters — an announcement it refused on the wire while
	// admitting the account anyway would be the same breach under a tidier
	// frame — and asserting it first is what makes a regression report the
	// foothold rather than the code beside it.
	requireNothingRecorded(t, self)

	refusal := requireRefusal(t, frame, pairing.ErrorStaleAttempt)
	require.Equal(t, attempt, refusal.AttemptID)
}

// The same frame with a reused attempt identifier, which is the class settled
// FIRST — before admission, and therefore before the admission's own "vault
// not accepted" refusal could have caught it.
//
// It is a separate test because it is a separate failure: with no vault row
// and a refusal that records evidence, a recording branch that read the vault
// this signer does not hold would kill the process on the control strand with
// one unauthenticated frame.
func TestAReusedAttemptUnderAnUnknownVaultIsRefusedRatherThanKillingTheProcess(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)

	self.acceptedVaults.byHash = map[string]*vault.Vault{}
	sample.accountM.VaultHash = artifacts.VaultManifest{}.Hash()
	require.NoError(t, sample.accountM.Validate())

	// The account this signer would hold, and the conflict the adoption would
	// answer with: the whole path past the ingress is live, and the reuse is
	// what it would run into. The ingress is what must stop it first.
	self.accounts.value = sample.accountRow(account.StateProvisioning)
	self.admissions.startErr = errWrap(account.ErrAttemptConflict)

	attempt := attemptID(t)
	frame, err := self.worker.Announce(t.Context(), sample.accountManifestControl(attempt), nil)

	require.NoError(t, err)

	requireNothingRecorded(t, self)

	refusal := requireRefusal(t, frame, pairing.ErrorStaleAttempt)
	require.Equal(t, attempt, refusal.AttemptID)
}

// requireNothingRecorded is the whole of what "no state" means for a control
// this signer refused at the ingress: every write the account-manifest path
// can make, asserted absent together.
//
// Together rather than sampled, and that is the point of the helper. A refusal
// that touched ONE of these would be a hostile frame with a foothold — an
// account admitted for a vault nobody accepted, an attempt adopted over it, a
// native computation started, a link in the append-only chain naming a vault
// or an account this signer does not hold. Naming the whole set in one place
// is what keeps a later test from proving three of them and calling it none.
//
// The audit chain is asserted EMPTY, not "one row for the refusal": this
// refusal is taken before the ceremony transaction is opened at all, so
// nothing records it. The evidence chain grows only where a Hub contradicts
// ITSELF (an identifier reused for different input), and an announcement
// naming a vault this signer never accepted contradicts nothing — it is an
// ordinary refusal of a legal question, and the V1 answer is the whole reply.
func requireNothingRecorded(t *testing.T, self *harness) {
	t.Helper()

	require.Empty(t, self.vaults.announced, "a refused announcement persisted a vault")

	require.Empty(t, self.admissions.started, "a refused announcement reached admission")
	require.Empty(
		t,
		self.ceremonies.Calls,
		"a refused announcement moved the account's ceremony — adopted, began, committed or moved an attempt terminal, accepted a certificate or activated an epoch",
	)
	require.Empty(t, self.execution.Calls,
		"a refused announcement ran a key generation, a self-test or a signature")

	require.Empty(t, self.evidence.recorded,
		"a refused announcement grew the append-only chain, which only a Hub contradicting itself may do")
	require.Empty(t, self.evidence.subjects,
		"a refused announcement filed evidence under a vault or an account this signer does not hold")
}

// The same refusal, over the wall clock: an account manifest whose own
// window has elapsed is refused before DKG, even against a vault this
// signer genuinely accepted.
func TestAccountManifestPastItsWindowIsRefusedBeforeDKG(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	sample.accountM.ExpiresAtUnixMs = testNow().Add(-time.Second).UnixMilli()

	self.acceptedVaults.byHash = map[string]*vault.Vault{
		sample.vaultManifest.Hash(): sample.vaultRow(vault.StateAccepted),
	}

	attempt := attemptID(t)
	frame, err := self.worker.Announce(t.Context(), sample.accountManifestControl(attempt), nil)

	require.NoError(t, err)
	refusal := requireRefusal(t, frame, pairing.ErrorAttemptExpired)
	require.Equal(t, attempt, refusal.AttemptID)

	require.Empty(t, self.admissions.started, "an expired account manifest reached admission")
}

// laterManifest is a second-layout version of the fixture vault at sequence,
// following its first version.
func (f *fixture) laterManifest(t *testing.T, sequence uint64) artifacts.VaultManifest {
	t.Helper()

	later := f.vaultManifest
	later.Version = artifacts.VaultManifestVersion2
	later.Sequence = sequence
	later.Change = artifacts.ChangeCreated

	if sequence > 0 {
		later.Change = artifacts.ChangeReplacement
		later.PreviousVaultHash = f.vaultManifest.Hash()
	}

	later.Participants = slices.Clone(later.Participants)
	for index := range later.Participants {
		later.Participants[index].Seat = artifacts.SeatPrefix + uuid.NewString()
	}

	require.NoError(t, later.Validate())

	return later
}

// An invitation to a second-layout version of sequence 1 or above takes the
// later-version path, and the decision stored for it is answered as the
// node's vault acceptance, with the stored bytes: nothing is signed again.
func TestALaterVersionInvitationTakesTheVersionPath(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	later := sample.laterManifest(t, 1)
	self.versions.handled = vault.Handled{
		Handling: vault.HandlingAnsweredStored,
		Answer:   storedVaultAcceptance([]byte("the stored decision"), []byte("its signature")),
	}

	frame := self.announce(t, pairing.Control{Class: pairing.ControlVaultInvitation, Canonical: later.Canonical()})

	response := requireResponse(t, frame, pairing.ResponseVaultAcceptance)
	require.Equal(t, []byte("the stored decision"), response.Artifact.Canonical)
	require.Equal(t, []byte("its signature"), response.Artifact.IdentitySignature)

	require.Len(t, self.versions.invited, 1)
	require.Equal(t, later.Canonical(), self.versions.invited[0].Canonical())
	require.Empty(t, self.vaults.announced, "a later version took the first-version path")
}

// A later version with nothing stored to answer, or one the node did not
// store, is answered with nothing.
func TestALaterVersionWithoutAStoredDecisionIsNotAnswered(t *testing.T) {
	t.Parallel()

	for _, handled := range []vault.Handled{
		vault.HandledAs(vault.HandlingStoredPending),
		vault.HandledAs(vault.HandlingAnsweredStored),
		{Handling: vault.HandlingRefused, Reason: vault.ReasonHolderNotFresh},
		vault.DroppedFor(vault.DropReasonNoVault),
	} {
		self := newHarness(t)
		sample := newFixture(t)
		self.versions.handled = handled

		frame := self.announce(t, pairing.Control{
			Class: pairing.ControlVaultInvitation, Canonical: sample.laterManifest(t, 1).Canonical(),
		})
		require.Nil(t, frame, "%s was answered", handled.Handling)
	}
}

// A first-layout invitation keeps the first-version path, and so does a
// second-layout version of sequence 0, a created version that names seats:
// it is stored there, and the managers' decision stored for it is answered
// as the node's vault acceptance.
func TestAFirstVersionInvitationKeepsTheFirstVersionPath(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	self.vaults.value = sample.vaultRow(vault.StateInvited)

	require.Nil(t, self.announce(t, sample.vaultControl()))

	created := sample.laterManifest(t, 0)
	decided := sample.vaultRow(vault.StateAccepted)
	decided.VaultHash, decided.Manifest = created.Hash(), created
	decided.Acceptance = storedVaultAcceptance([]byte("the managers' acceptance"), []byte("its signature"))
	self.vaults.value = decided

	frame := self.announce(t, pairing.Control{Class: pairing.ControlVaultInvitation, Canonical: created.Canonical()})

	response := requireResponse(t, frame, pairing.ResponseVaultAcceptance)
	require.Equal(t, []byte("the managers' acceptance"), response.Artifact.Canonical)
	require.Equal(t, []byte("its signature"), response.Artifact.IdentitySignature)

	require.Len(t, self.vaults.announced, 2)
	require.Equal(t, created.Hash(), self.vaults.announced[1].Hash())
	require.Empty(t, self.versions.invited, "a first version took the later-version path")
}

// A client's stop is answered with the node's own decision on the version:
// the rejection the later-version path stored for it, or the decision stored
// before it, as stored bytes. Every other notice, and a stop that left no
// decision of this node, is answered with nothing.
func TestAClientStopIsAnsweredWithTheNodesStoredDecision(t *testing.T) {
	t.Parallel()

	sample := newFixture(t)
	later := sample.laterManifest(t, 1)
	stored := storedVaultAcceptance([]byte("the node's rejection"), []byte("its signature"))
	notice := func(outcome pairing.NoticeOutcome) pairing.Control {
		return pairing.Control{Class: pairing.ControlVaultRevisionNotice, Notice: &pairing.VaultNotice{
			ManifestCanonical: later.Canonical(), Outcome: outcome, Decisions: nil,
		}}
	}

	for _, answered := range []vault.Handling{vault.HandlingRejectedByNode, vault.HandlingAnsweredStored} {
		self := newHarness(t)
		self.versions.handled = vault.Handled{Handling: answered, Answer: stored}

		frame := self.announce(t, notice(pairing.NoticeOutcomeClientStopped))

		response := requireResponse(t, frame, pairing.ResponseVaultAcceptance)
		require.Equal(t, []byte("the node's rejection"), response.Artifact.Canonical)
		require.Equal(t, []byte("its signature"), response.Artifact.IdentitySignature)
		require.Len(t, self.versions.notices, 1)
	}

	for _, unanswered := range []struct {
		outcome pairing.NoticeOutcome
		handled vault.Handled
	}{
		{pairing.NoticeOutcomeClientStopped, vault.HandledAs(vault.HandlingNoRejectionSlot)},
		{pairing.NoticeOutcomeClientStopped, vault.HandledAs(vault.HandlingAnsweredStored)},
		{pairing.NoticeOutcomeClientStopped, vault.Handled{Handling: vault.HandlingRefused, Answer: stored}},
		{pairing.NoticeOutcomeRejected, vault.Handled{Handling: vault.HandlingAnsweredStored, Answer: stored}},
		{pairing.NoticeOutcomeAcceptedByAll, vault.Handled{Handling: vault.HandlingRejectedByNode, Answer: stored}},
	} {
		self := newHarness(t)
		self.versions.handled = unanswered.handled

		require.Nil(t, self.announce(t, notice(unanswered.outcome)),
			"%s handled as %s was answered", unanswered.outcome, unanswered.handled.Handling)
	}
}

// A lineage frame reaches the later-version path decoded, the first version
// first, each version with its decisions and the keys the hub names; one
// whose artifacts do not decode reaches nothing. Neither is answered.
func TestALineageFrameReachesTheVersionPath(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	later := sample.laterManifest(t, 1)
	signer := sample.roster[0]

	acceptance, err := artifacts.NewVaultAcceptance(sample.identities[signer], later.Hash(), signer.UUID(),
		artifacts.DecisionAccepted, testNow().UnixMilli())
	require.NoError(t, err)

	lineage := &pairing.VaultLineageFrame{
		VaultID: ids.VaultID(sample.vaultID),
		Versions: []pairing.VaultVersionFrame{
			{ManifestCanonical: sample.vaultManifest.Canonical(), Acceptances: nil},
			{ManifestCanonical: later.Canonical(), Acceptances: []pairing.SignedVaultDecision{{
				Acceptance: pairing.SignedArtifact{
					Canonical: acceptance.Canonical(), IdentitySignature: acceptance.IdentitySignature,
				},
				IdentityPublicKey: sample.publics[signer],
			}}},
		},
	}

	require.Nil(t, self.announce(t, pairing.Control{Class: pairing.ControlVaultLineage, Lineage: lineage}))

	require.Equal(t, []ids.VaultID{ids.VaultID(sample.vaultID)}, self.versions.vaultIDs)
	require.Len(t, self.versions.lineages, 1)

	entries := self.versions.lineages[0]
	require.Len(t, entries, 2)
	require.Equal(t, sample.vaultManifest.Hash(), entries[0].Manifest.Hash())
	require.Empty(t, entries[0].Acceptances)
	require.Equal(t, later.Hash(), entries[1].Manifest.Hash())
	require.Len(t, entries[1].Acceptances, 1)
	require.NoError(t, artifacts.VerifyVaultDecision(later, entries[1].Acceptances[0]))

	broken := &pairing.VaultLineageFrame{
		VaultID:  ids.VaultID(sample.vaultID),
		Versions: []pairing.VaultVersionFrame{{ManifestCanonical: []byte("not a manifest"), Acceptances: nil}},
	}

	require.Nil(t, self.announce(t, pairing.Control{Class: pairing.ControlVaultLineage, Lineage: broken}))
	require.Len(t, self.versions.lineages, 1, "an undecodable lineage reached the version path")
}

// The node's own decisions a hub returns reach the later-version path as
// they came, and are not answered.
func TestAnOwnDecisionsFrameReachesTheVersionPath(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	decisions := []pairing.SignedArtifact{{Canonical: []byte("a decision"), IdentitySignature: []byte("signed")}}

	require.Nil(t, self.announce(t, pairing.Control{
		Class:        pairing.ControlOwnDecisions,
		OwnDecisions: &pairing.OwnDecisionsFrame{VaultID: ids.VaultID(sample.vaultID), Decisions: decisions},
	}))

	require.Equal(t, []ids.VaultID{ids.VaultID(sample.vaultID)}, self.versions.vaultIDs)
	require.Equal(t, [][]artifact.Signed{{{Canonical: []byte("a decision"), IdentitySignature: []byte("signed")}}},
		self.versions.decisions)
}

// A first version announced for a vault the node is only joining is refused
// as a conflict, and its evidence names no vault: nothing that cannot be
// deleted may name a vault whose managers have not decided.
func TestAFirstVersionOfAJoiningVaultIsRecordedWithoutAVault(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	self.vaults.err = errors.Join(errWrap(errorz.VaultImmutableMismatch), vault.ErrVaultJoining)

	requireRefusal(t, self.announce(t, sample.vaultControl()), pairing.ErrorStaleAttempt)
	require.Equal(t, []audit.EventType{audit.EventTypeMismatchDetected}, self.evidence.recorded)
	require.Equal(t, []audit.Subject{audit.NoSubject()}, self.evidence.subjects)
}
