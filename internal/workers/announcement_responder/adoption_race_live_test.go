package announcement_responder_test

import (
	"context"
	"crypto/rand"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/envelope"
	coreidentity "github.com/vilna-io/vks-core/identity"

	accountservice "github.com/vilna-io/vks-signer/internal/app/account_service"
	auditservice "github.com/vilna-io/vks-signer/internal/app/audit_service"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcement_responder"
)

// Two announcements can pass the read that looks for the row they are about to
// write, and then the write settles them. What the loser is told is decided by
// WHICH constraint refused it, and the two answers must not be confused: an
// identifier reused for different bytes is the Hub contradicting itself, and
// carries evidence into the audit chain; a fresh identifier that lost a race
// for one live slot is an ordinary refusal of a legal question.
//
// Both tests below stage the same interleaving against a real database and
// differ only in what the racers ask for. Between them they pin the read-back
// that classifies a refused insert: the loser of the adoption race finds a row
// under the identifier, and the loser of the remint race finds none — one
// classification for both would file the second as a security event the Hub
// never earned, or wave the first through unrecorded.

// The racing loser of an adoption is answered and recorded.
//
// One attempt identifier, two different accounts: the loser is told
// STALE_ATTEMPT and the reuse is written into the audit chain. The two halves
// are asserted together because either alone would be a half-kept promise — a
// refusal nobody recorded leaves no evidence, and evidence nobody was told
// about leaves the Hub reannouncing.
//
//nolint:paralleltest // one throwaway database with a barrier inside; races must not overlap.
func TestTheLoserOfAnAdoptionRaceIsRefusedAndRecorded(t *testing.T) {
	stage := newRaceStage(t)
	shared := attemptID(t)

	// One vault each: two accounts of ONE vault would contend for the
	// one-provisioning-per-vault lease before ever reaching the attempt, and
	// that race is not what this test is about.
	leftSample := reVaulted(t, newFixture(t), uuid.MustParse("6a11e5e0-0000-4000-8000-0000000000a1"))
	rightSample := reVaulted(t, newFixture(t), uuid.MustParse("6a11e5e0-0000-4000-8000-0000000000b2"))

	stage.seedAccount(t, leftSample)
	stage.seedAccount(t, rightSample)

	left := stage.node(t, leftSample, shared)
	right := stage.node(t, rightSample, shared)

	raced := stage.race(t, left, right, pairing.ErrorStaleAttempt, 2)

	require.Equal(t, pairing.ErrorStaleAttempt, raced.loser.frame.Error.Code)
	require.Contains(t, raced.loser.frame.Error.Message, "already adopted for different input")
	require.Equal(t, shared, raced.loser.frame.Error.AttemptID)

	require.Equal(t, 1, auditEventCount(t, stage.database, audit.EventMismatchDetected),
		"the identifier the Hub reused for different bytes left no evidence")

	// The winner's row is what stands, untouched by the refusal beside it.
	stored, err := stage.ceremonies.Attempt(t.Context(), shared)
	require.NoError(t, err)
	require.NotNil(t, stored)
	require.Equal(t, raced.winner.node.account.AccountID, stored.AccountID)
	require.Equal(t, raced.winner.node.account.Manifest.Hash(), stored.RequestHash)
}

// The racing loser of a REMINT is refused as TEMPORARILY blocked, and records
// nothing.
//
// Two DIFFERENT fresh identifiers for one account epoch: the account-row lock
// admits one transaction to the insert while the other waits. Once the first
// commits, the waiter sees its live sibling and is refused — but under the
// retryable word, and with no link in the audit chain, because nothing here
// was reused and nothing contradicted itself. A signer that filed this as a
// security event would be reporting the Hub for asking a question it was
// entitled to ask.
//
// The code was STALE_ATTEMPT until the live-sibling distinction: what the
// loser met is a slot held by an attempt that has not finished, so telling the
// Hub "this work is over" closed a replacement it was entitled to mint and
// left the account uncovered. The winner is the only row either way, which is
// what the assertions below still hold.
//
//nolint:paralleltest // one throwaway database with a barrier inside; races must not overlap.
func TestTheLoserOfARemintRaceIsRefusedWithoutRecordingReuse(t *testing.T) {
	stage := newRaceStage(t)
	sample := newFixture(t)
	stage.seedAccount(t, sample)

	left := stage.node(t, sample,
		ids.AttemptIDFromUUID(uuid.MustParse("7e111111-0000-4000-8000-000000000001")))
	right := stage.node(t, sample,
		ids.AttemptIDFromUUID(uuid.MustParse("7e222222-0000-4000-8000-000000000002")))

	raced := stage.race(t, left, right, pairing.ErrorControlOverload, 1)

	require.Equal(t, pairing.ErrorControlOverload, raced.loser.frame.Error.Code)
	require.Contains(t, raced.loser.frame.Error.Message, "still finishing")
	require.Equal(t, raced.loser.node.control.AttemptID, raced.loser.frame.Error.AttemptID,
		"the refusal named an attempt other than the one it was about")

	require.Equal(t, 0, auditEventCount(t, stage.database, audit.EventMismatchDetected),
		"a fresh identifier that lost a race was recorded as identifier reuse")

	// The winner kept the slot, and it is the only attempt row there is.
	stored, err := stage.ceremonies.Attempt(t.Context(), raced.winner.node.control.AttemptID)
	require.NoError(t, err)
	require.NotNil(t, stored)

	lost, err := stage.ceremonies.Attempt(t.Context(), raced.loser.node.control.AttemptID)
	require.NoError(t, err)
	require.Nil(t, lost, "the refused announcement left a row behind")
}

// An attempt identifier the Hub already bound to other work leaves NO account
// behind, and this is the property the two races above cannot show: they both
// start from an account that is already there.
//
// Admission and adoption are one transaction for exactly this reason.
// Committed separately, the second announcement below would admit a brand new
// account and its first epoch, THEN discover the reused identifier and refuse —
// and the refusal cannot roll admission back. What is left is a PROVISIONING
// account nothing will finish: it holds the vault's one key-generation slot
// (accounts_one_provisioning_per_vault_key) and a place under the manager's
// ceiling, forever, on nothing but a Hub's contradiction.
//
// Everything below is the real service: the real admission door, the real
// ceremony service, the real repositories and a real database.
//
//nolint:paralleltest // one throwaway database shared with the races above.
func TestAReusedAttemptIdentifierAdmitsNoAccountAtAll(t *testing.T) {
	stage := newRaceStage(t)
	shared := attemptID(t)

	// The identifier is spent first, by an account this signer holds.
	taken := reVaulted(t, newFixture(t), uuid.MustParse("6a11e5e0-0000-4000-8000-0000000000c3"))
	stage.seedAccount(t, taken)

	first := stage.node(t, taken, shared)
	_, err := first.worker.Announce(t.Context(), first.control, nil)
	require.NoError(t, err)

	bound, err := stage.ceremonies.Attempt(t.Context(), shared)
	require.NoError(t, err)
	require.NotNil(t, bound, "the first announcement never adopted the identifier it was given")

	// A SECOND account, absent from this signer entirely, announced under the
	// same identifier. Its vault is accepted and its manifest is admissible:
	// the reused attempt id is the only thing wrong with the announcement.
	fresh := reVaulted(t, newFixture(t), uuid.MustParse("6a11e5e0-0000-4000-8000-0000000000d4"))
	stage.seedVault(t, fresh)

	second := stage.node(t, fresh, shared)
	frame, err := second.worker.Announce(t.Context(), second.control, nil)
	require.NoError(t, err)

	require.NotNil(t, frame)
	require.Equal(t, pairing.SignerFrameError, frame.Kind)
	require.Equal(t, pairing.ErrorStaleAttempt, frame.Error.Code)
	require.Contains(t, frame.Error.Message, "already adopted for different input")

	// Nothing was born: no account, no epoch, and no MPC work started.
	admitted, err := postgres.NewAccountRepo(stage.handle).GetByAccountID(
		t.Context(), ids.AccountIDFromUUID(fresh.accountID))
	require.NoError(t, err)
	require.Nil(t, admitted, "a refused attempt left an admitted account behind")

	epoch, err := postgres.NewEpochRepo(stage.handle).GetByAccountIDAndKeyEpoch(
		t.Context(), ids.AccountIDFromUUID(fresh.accountID), 0)
	require.NoError(t, err)
	require.Nil(t, epoch, "a refused attempt left an account epoch behind")

	require.Empty(t, second.execution.Calls,
		"a refused attempt reached the native computation")

	// And the vault is free: nothing holds its one key-generation slot, so the
	// operator can create the account again.
	unfinished, err := postgres.NewAccountRepo(stage.handle).CountUnfinishedByVault(
		t.Context(), ids.VaultIDFromUUID(fresh.vaultID))
	require.NoError(t, err)
	require.Zero(t, unfinished, "a refused attempt left the vault holding a provisioning account")

	assertAdmissionRetriesAfterVaultRelease(t, stage, fresh)
}

// raceStage is one signer over a real database: the ceremony service both
// races drive, and nothing else. The native computation is faked in each
// racer, so what the tests observe is the storage layer and the answers it
// produces.
type raceStage struct {
	database   *pgtest.Database
	handle     *postgres.Database
	manager    *postgres.Manager
	self       *liveSigner
	accounts   *accountservice.Service
	ceremonies *accountservice.Ceremonies
	admissions *accountservice.Admissions
	evidence   *auditservice.Records
	vaults     *fakeAcceptedVaults
}

func newRaceStage(t *testing.T) *raceStage {
	t.Helper()

	database := pgtest.New(t, filepath.Join("..", "..", "..", "database", "postgres", "migrations"))
	handle := postgres.NewDatabase(database.Pool(t))
	self := newRaceSigner(t, handle)
	seedSettingsRow(t, self, "race-stage")

	manager := postgres.NewManager(handle)
	auditor := auditservice.New(manager, postgres.NewAuditEventRepo(handle), self, auditservice.NewRespMapper())
	accountRepo := postgres.NewAccountRepo(handle)
	vaultRepo := postgres.NewVaultRepo(handle)

	// The admission door is REAL here, and it has to be: the property these
	// tests pin is that a refused attempt leaves no account behind, and a faked
	// admission cannot show it either way.
	accounts := accountservice.New(accountservice.Dependencies{
		Manager:     manager,
		Accounts:    accountRepo,
		Vaults:      vaultRepo,
		Settings:    postgres.NewSettingsRepo(handle),
		Auditor:     auditor,
		Materials:   postgres.NewMaterialRepo(handle),
		Epochs:      postgres.NewEpochRepo(handle),
		Descriptors: liveDescriptors{backend: cbmpc.New()},
		Now:         testNow,
	})

	ceremonies := accountservice.NewCeremonies(accountservice.CeremoniesDependencies{
		Manager:      manager,
		Accounts:     accountRepo,
		Epochs:       postgres.NewEpochRepo(handle),
		Attempts:     postgres.NewCeremonyAttemptRepo(handle),
		Materials:    postgres.NewMaterialRepo(handle),
		Certificates: postgres.NewCertificateRepo(handle),
		Auditor:      auditor,
		Identity:     self,
		Now:          testNow,
	})

	return &raceStage{
		database:   database,
		handle:     handle,
		manager:    manager,
		self:       self,
		accounts:   accounts,
		ceremonies: ceremonies,
		admissions: accountservice.NewAdmissions(manager, accounts, ceremonies),
		evidence:   auditservice.NewRecords(manager, auditor),
		vaults:     &fakeAcceptedVaults{mu: sync.Mutex{}, byHash: map[string]*vault.Vault{}},
	}
}

// race runs both announcements against the barrier and returns them told
// apart.
//
// The barrier makes the insert overlap deterministic. Distinct account rows
// allow both identifier-reuse racers through to the attempt insert; racers on
// one account serialize at its row lock, so exactly one reaches that insert.
//
// The loser's code is the caller's, because the two races answer with
// different words: identifier reuse is permanent (STALE_ATTEMPT) and a fresh
// id that lost the one live slot is temporary (CONTROL_OVERLOAD).
func (stage *raceStage) race(
	t *testing.T, left, right *raceNode, loserCode pairing.ErrorCode, blockedWriters int,
) raceOutcome {
	t.Helper()

	release := holdAttemptInserts(t, stage.database)
	// Keep the winner's slot live until the other announcement is refused.
	finishNative := make(chan time.Time)
	releaseNative := sync.OnceFunc(func() { close(finishNative) })
	defer releaseNative()
	left.native.WaitUntil(finishNative)
	right.native.WaitUntil(finishNative)

	answers := make(chan raceAnswer, 2)

	go left.announce(t, answers)
	go right.announce(t, answers)

	awaitBlockedWriters(t, stage.database, blockedWriters)
	release()

	return settleRace(t, collectRace(t, answers, releaseNative), loserCode)
}

// seedVault commits the ACCEPTED vault an account manifest is admitted under.
//
// An accepted row cannot be born by the insert (its statement carries no
// decision columns), so the stage walks the real two-step: the invitation's
// insert, then the manager decision's update.
func (stage *raceStage) seedVault(t *testing.T, sample *fixture) {
	t.Helper()

	require.NoError(t, stage.manager.Do(t.Context(), func(ctx context.Context) error {
		vaults := postgres.NewVaultRepo(stage.handle)

		inserted, err := vaults.Insert(ctx, sample.vaultRow(vault.StateInvited))
		if err != nil {
			return err
		}

		require.True(t, inserted)

		row, err := vaults.GetLockByVaultID(ctx, ids.VaultIDFromUUID(sample.vaultID))
		if err != nil {
			return err
		}

		row.State = vault.StateAccepted
		row.Acceptance = storedVaultAcceptance([]byte("the race stage's stored acceptance"), nil)
		row.DecidedAt = &row.Acceptance.DecidedAt
		row.UpdatedAt = row.Acceptance.DecidedAt

		affected, err := vaults.UpdateDecision(ctx, row)
		if err != nil {
			return err
		}

		require.Equal(t, int64(1), affected)

		return nil
	}))
}

// seedAccount commits the accepted vault, the account and its first epoch a
// key generation runs over — the rows the real admission would otherwise
// create — so the attempt table is the only thing the racers fight over.
//
// The admission the racers then run converges on this row, which is what keeps
// the race about the attempt identifier rather than about the ceiling.
func (stage *raceStage) seedAccount(t *testing.T, sample *fixture) {
	t.Helper()

	stage.seedVault(t, sample)

	created, err := account.New(ids.VaultIDFromUUID(sample.vaultID), sample.accountM, testNow())
	require.NoError(t, err)

	require.NoError(t, stage.manager.Do(t.Context(), func(ctx context.Context) error {
		accountInserted, insertErr := postgres.NewAccountRepo(stage.handle).Create(ctx, created, &account.Epoch{
			AccountID: created.AccountID, KeyEpoch: created.KeyEpoch,
			State:     account.EpochStatePreparing,
			CreatedAt: testNow(), UpdatedAt: testNow(),
		})
		if insertErr != nil {
			return insertErr
		}

		require.True(t, accountInserted)

		return nil
	}))
}

// raceNode is one announcement in the race: its own account, its own attempt
// identifier, and a worker whose native work does not run.
type raceNode struct {
	account   *account.Account
	control   pairing.Control
	worker    *workersannouncementresponder.Worker
	execution *workersannouncementresponder.MockAttemptExecution
	native    *mock.Call
}

type raceAnswer struct {
	node  *raceNode
	frame *pairing.SignerFrame
	err   error
}

// node builds one racer over the account the fixture names. Both racers of
// one race share the accepted-vault lookup, each manifest naming its own
// vault by hash.
func (stage *raceStage) node(t *testing.T, sample *fixture, attempt ids.AttemptID) *raceNode {
	t.Helper()

	admitted := sample.accountRow(account.StateProvisioning)

	stage.vaults.byHash[sample.vaultManifest.Hash()] = sample.vaultRow(vault.StateAccepted)

	execution := workersannouncementresponder.NewMockAttemptExecution(t)
	// Races control when the fake computation may finish.
	native := execution.EXPECT().RunDKG(mock.Anything, mock.Anything).
		Return(workersannouncementresponder.DKGResult{}, noopRelease, errNoNativeRun).Maybe()

	worker := workersannouncementresponder.New(workersannouncementresponder.Dependencies{
		Vaults:         nil,
		AcceptedVaults: stage.vaults,
		Accounts:       stage.ceremonies,
		Admissions:     stage.admissions,
		Ceremonies:     stage.ceremonies,
		Transactions:   nil,
		Evidence:       stage.evidence,
		Execution:      execution,
		Relay:          workersannouncementresponder.NewRelay(stage.self, stage.ceremonies, testNow),
		Chains:         testChains,
		Now:            testNow,
	})

	return &raceNode{
		account:   admitted,
		control:   sample.accountManifestControl(attempt),
		worker:    worker,
		execution: execution,
		native:    native,
	}
}

// reVaulted moves a fixture's whole account onto another vault and another
// account identifier, which is what makes two announcements of ONE attempt id
// carry different immutable input while contending for nothing but that
// identifier. The account id moves too because a fixture is born with a fixed
// one: two of them un-rekeyed would collide on the account table long before
// reaching the attempt the race is about.
func reVaulted(t *testing.T, sample *fixture, vaultID uuid.UUID) *fixture {
	t.Helper()

	sample.vaultID = vaultID
	sample.vaultManifest.VaultID = vaultID
	require.NoError(t, sample.vaultManifest.Validate())

	sample.accountID = uuid.Must(uuid.NewV7())
	sample.accountM.VaultHash = sample.vaultManifest.Hash()
	sample.accountM.AccountID = sample.accountID
	require.NoError(t, sample.accountM.Validate())

	return sample
}

func (n *raceNode) announce(t *testing.T, answers chan<- raceAnswer) {
	t.Helper()

	frame, err := n.worker.Announce(t.Context(), n.control, nil)
	answers <- raceAnswer{node: n, frame: frame, err: err}
}

// collectRace waits for both racers rather than blocking forever on the one
// that did not answer.
func collectRace(t *testing.T, answers <-chan raceAnswer, releaseNative func()) [2]raceAnswer {
	t.Helper()

	var collected [2]raceAnswer

	for index := range collected {
		select {
		case collected[index] = <-answers:
			releaseNative()
		case <-time.After(30 * time.Second):
			t.Fatal("a racing announcement never answered")
		}
	}

	return collected
}

// raceOutcome is the race told apart: which announcement was refused the
// identifier, and which one kept it.
type raceOutcome struct {
	loser  raceAnswer
	winner raceAnswer
}

// settleRace names the two racers by what they answered: the loser is the one
// refused with loserCode -- STALE_ATTEMPT for identifier reuse,
// CONTROL_OVERLOAD for a fresh id that lost the one live slot -- and the
// winner is whatever the other one did with the attempt it adopted.
func settleRace(t *testing.T, answers [2]raceAnswer, loserCode pairing.ErrorCode) raceOutcome {
	t.Helper()

	for _, answer := range answers {
		require.NoError(t, answer.err,
			"a racing announcement failed instead of answering the Hub")
		require.NotNil(t, answer.frame, "a racing announcement said nothing at all")
		require.Equal(t, pairing.SignerFrameError, answer.frame.Kind)
	}

	first, second := answers[0], answers[1]
	if first.frame.Error.Code == loserCode {
		return raceOutcome{loser: first, winner: second}
	}

	return raceOutcome{loser: second, winner: first}
}

// newRaceSigner is the identity half of the product harness, over a database
// that carries its row: the same fixture the product-path tests use, without
// the services they build on it.
func newRaceSigner(t *testing.T, handle *postgres.Database) *liveSigner {
	t.Helper()

	public, private, err := coreidentity.Generate(rand.Reader)
	require.NoError(t, err)

	encPublic, encPrivate, err := envelope.GenerateEncryptionKey(rand.Reader)
	require.NoError(t, err)

	self := &liveSigner{
		signerID: ids.SignerIDFromUUID(uuid.Must(uuid.NewV7())),
		identity: private, public: public, encPublic: encPublic, encPrivate: encPrivate,
		handle: handle, vaults: nil, ceremonies: nil, transactions: nil, decisions: nil,
		accounts: nil, worker: nil, relay: nil,
	}

	seedIdentityRow(t, self)

	return self
}

// holdAttemptInserts stops every insert into ceremony_attempts until the
// returned release is called, and is how both racers are made to arrive at the
// insert having each read no row.
func holdAttemptInserts(t *testing.T, database *pgtest.Database) func() {
	t.Helper()

	return pgtest.HoldInsertBarrier(t, database,
		pgtest.InstallInsertBarrier(t, database, "ceremony_attempts"))
}

// awaitBlockedWriters waits until the named number of writers are stopped at
// the barrier, which is what proves the race is a race rather than two
// announcements that happened to run one after the other.
func awaitBlockedWriters(t *testing.T, database *pgtest.Database, count int) {
	t.Helper()

	pgtest.AwaitBlockedWriters(t, database, count, 30*time.Second,
		"the expected announcements must reach the attempt insert before either commits")
}

func auditEventCount(t *testing.T, database *pgtest.Database, eventType audit.EventType) int {
	t.Helper()

	var count int

	require.NoError(t, database.Owner.QueryRow(t.Context(),
		"SELECT count(*) FROM audit_events WHERE event_type = $1", string(eventType)).Scan(&count))

	return count
}

// errNoNativeRun ends the winner's attempt without a quorum: it carries no
// error code, so it is classified as a lost native computation.
var errNoNativeRun = errors.New("this test runs no native computation")

// The same unadmitted control stays retryable while a predecessor holds the vault.
func assertAdmissionRetriesAfterVaultRelease(t *testing.T, stage *raceStage, fresh *fixture) {
	t.Helper()
	predecessor := fresh.accountM
	predecessor.AccountID = uuid.Must(uuid.NewV7())
	admitted, err := stage.accounts.Admit(t.Context(), predecessor)
	require.NoError(t, err)
	require.NotNil(t, admitted)
	pending := stage.node(t, fresh, attemptID(t))
	frame, err := pending.worker.Announce(t.Context(), pending.control, nil)
	require.ErrorIs(t, err, errorz.VaultAccountInProgress)
	require.Nil(t, frame, "a transient local slot closed the Hub's attempt")
	accounts := postgres.NewAccountRepo(stage.handle)
	stored, err := accounts.GetByAccountID(t.Context(), pending.account.AccountID)
	require.NoError(t, err)
	require.Nil(t, stored, "the blocked control admitted an account")
	epoch, err := postgres.NewEpochRepo(stage.handle).
		GetByAccountIDAndKeyEpoch(t.Context(), pending.account.AccountID, 0)
	require.NoError(t, err)
	require.Nil(t, epoch, "the blocked control admitted an epoch")
	attempt, err := stage.ceremonies.Attempt(t.Context(), pending.control.AttemptID)
	require.NoError(t, err)
	require.Nil(t, attempt, "the blocked control adopted an attempt")
	require.Empty(t, pending.execution.Calls, "the blocked control started native work")
	_, err = stage.accounts.Close(t.Context(), admitted.AccountID, predecessor.Hash(), "aborted")
	require.NoError(t, err)
	// Retry the exact original control; the existing execution seam ends this test's run.
	_, err = pending.worker.Announce(t.Context(), pending.control, nil)
	require.NoError(t, err)
	stored, err = accounts.GetByAccountID(t.Context(), pending.account.AccountID)
	require.NoError(t, err)
	require.NotNil(t, stored)
	attempt, err = stage.ceremonies.Attempt(t.Context(), pending.control.AttemptID)
	require.NoError(t, err)
	require.NotNil(t, attempt)
	pending.execution.AssertNumberOfCalls(t, "RunDKG", 1)
}
