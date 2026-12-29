package transferservice_test

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/transfertest"
)

// unitsRound is one round of the units of the account and its vault that
// run while the switch holds its unit open. racing are the units that take
// locks of the account or of its transactions and no vault row, started
// beside the switch: those that lock a transaction or attempt row first
// finish while it holds the account row, since the key share their audit
// event takes is free under FOR NO KEY UPDATE, and the end of a signing
// attempt, which takes the account row FOR SHARE before anything else, waits
// for the switch holding nothing and finishes after it. held are the units
// of the vault, and of other accounts in it, started once the switch holds
// its rows: waiting is how many of them wait for the vault row the switch
// holds, and every one finishes once the switch commits.
type unitsRound struct {
	racing  map[string]func(ctx context.Context) error
	held    map[string]func(ctx context.Context) error
	waiting int
	// failing is the transaction whose attempt the end of a signing attempt
	// fails.
	failing ids.IntentID
}

// The units of the round, by the form they take part in.
const (
	unitIngress       = "an intent's ingress"
	unitApproval      = "a manager's approval"
	unitAdoption      = "a signing adoption"
	unitResult        = "a signing result"
	unitParticipation = "a participation"
	unitFailSigning   = "the end of a signing attempt"
)

// The held units.
const (
	unitAbort      = "the abort of the try"
	unitAdmission  = "a try admission"
	unitSelfTest   = "a self-test adoption"
	unitRound      = "a backup round's storing unit"
	unitGeneration = "another account's key generation and acceptance"
	unitLifecycle  = "a self-test's lifecycle"
	unitSweep      = "the try sweep"
)

// heldUnits are the held units a round runs.
func heldUnits() []string {
	return []string{unitAbort, unitAdmission, unitSelfTest, unitRound, unitGeneration, unitLifecycle, unitSweep}
}

// racingUnits are the racing units a round runs; a test of one of them
// alone narrows it.
func racingUnits() []string {
	return []string{unitIngress, unitApproval, unitAdoption, unitResult, unitParticipation, unitFailSigning}
}

// unitsFixture is what every round of the units is set up from: the try,
// its answers and self-tests and the account's acceptance as they stand
// before the first switch, kept by the database's owner, and the quorum
// whose self-test the adoption takes.
type unitsFixture struct {
	switching

	party *transfertest.Party
	// units are the party as each unit sees it: over a pool of its own, so
	// that no unit waits on another's connection.
	units    map[string]*transfertest.Party
	start    heldState
	request  transferservice.SelfTestRequest
	decision *transactionservice.Service
	// observer is the pool every round counts the lock waiters over.
	observer *pgxpool.Pool
}

func newUnitsFixture(t *testing.T) *unitsFixture {
	t.Helper()

	made := newSwitching(t)
	party := made.kept
	fixture := &unitsFixture{
		switching: made, party: party, start: made.startState(t, party),
		request: made.selfTestRequest(t, party), decision: made.decisions(t, party),
		units: map[string]*transfertest.Party{}, observer: party.Database.Pool(t, pgtest.Owner, 3),
	}

	for _, name := range append(racingUnits(), heldUnits()...) {
		own := *party
		own.Worker = made.world.WorkerHandle(t, party)
		fixture.units[name] = &own
	}

	for _, statement := range []string{
		"CREATE TABLE switch_saved_tries AS SELECT * FROM transfer_tries",
		"CREATE TABLE switch_saved_answers AS SELECT * FROM transfer_answers",
		"CREATE TABLE switch_saved_self_tests AS SELECT * FROM transfer_self_tests",
		"CREATE TABLE switch_saved_acceptances AS SELECT * FROM account_acceptances",
	} {
		_, err := party.Database.Owner.Exec(t.Context(), statement)
		require.NoError(t, err, "%s", statement)
	}

	return fixture
}

// decisionIdentity is the node's identity as the management API process
// holds it: it signs the managers' decisions on transactions.
type decisionIdentity struct{ party *transfertest.Party }

func (i decisionIdentity) Metadata(ctx context.Context) (domainsigner.Identity, error) {
	return i.party.Custodian.Metadata(ctx)
}

func (i decisionIdentity) SignTransactionDecisionCanonical(
	ctx context.Context, value domainsigner.TransactionDecisionCanonical,
) ([]byte, error) {
	return i.party.SignTransactionApproval(ctx, value)
}

// managerAuthorizer authorizes every decision as one manager's.
type managerAuthorizer struct{ actor auth.Actor }

func (a managerAuthorizer) Authorize(context.Context, auth.Principal, auth.Action, []auth.UserID) (auth.Actor, error) {
	return a.actor, nil
}

// decisions composes party's management decisions on transactions over its
// database under the management API process's role, as one manager, whose
// user row it stores. The authorization itself is no part of the account's
// locks: it reads the manager's own rows.
func (s switching) decisions(t *testing.T, party *transfertest.Party) *transactionservice.Service {
	t.Helper()

	now := time.Now().UTC()
	user := auth.User{
		ID: ids.UserID(uuid.New()), Login: "manager", Role: auth.RoleOwner, State: auth.UserStateActive,
		PasswordPHC: "fixture", CredentialsVersion: 1, CreatedAt: now, UpdatedAt: now,
	}

	require.NoError(t, postgres.NewManager(party.Owner).Do(t.Context(), func(ctx context.Context) error {
		return postgres.NewAuthRepo(party.Owner).InsertUser(ctx, user)
	}))

	handle := s.world.APIHandle(t, party)
	service, err := transactionservice.New(transactionservice.Params{
		Authorizer:   managerAuthorizer{actor: auth.Actor{UserID: user.ID, LoginSnapshot: user.Login}},
		Auditor:      auditservice.NewChain(postgres.NewAuditEventRepo(handle), party.Custodian),
		DomainMapper: transactionservice.NewDomainMapper(),
		Identity:     decisionIdentity{party: party},
		Manager:      postgres.NewManager(handle),
		Repo:         postgres.NewTransactionRepo(handle),
		RespMapper:   transactionservice.NewRespMapper(),
		Now:          func() time.Time { return time.Now().UTC() },
	})
	require.NoError(t, err)

	return service
}

// prepare sets the round up as its owner: the account back on key epoch 0
// after an earlier round; the try with its answers and every self-test but
// the adoption's quorum's, and the acceptance, as before the first switch;
// the count of self-tests ended, so the adoption is under its limit.
func (f *unitsFixture) prepare(t *testing.T, round int) {
	t.Helper()

	if round > 0 {
		f.moveBack(t, f.party, f.start)
	}

	accountID := f.world.Account.ID.UUID()
	quorum := make([]string, 0, len(f.request.Quorum))

	for _, member := range f.request.Quorum {
		quorum = append(quorum, member.String())
	}

	tx, err := f.party.Database.Owner.Begin(t.Context())
	require.NoError(t, err)

	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{"DELETE FROM transfer_tries WHERE account_id = $1", []any{accountID}},
		{"INSERT INTO transfer_tries SELECT * FROM switch_saved_tries", nil},
		{"INSERT INTO transfer_answers SELECT * FROM switch_saved_answers", nil},
		{`INSERT INTO transfer_self_tests SELECT * FROM switch_saved_self_tests
			WHERE NOT (quorum_signer_ids @> $1::uuid[] AND quorum_signer_ids <@ $1::uuid[])`, []any{quorum}},
		{"DELETE FROM transfer_self_test_counts WHERE account_id = $1", []any{accountID}},
		{"DELETE FROM account_acceptances WHERE account_id = $1", []any{accountID}},
		{"INSERT INTO account_acceptances SELECT * FROM switch_saved_acceptances WHERE account_id = $1",
			[]any{accountID}},
	} {
		_, err = tx.Exec(t.Context(), statement.sql, statement.args...)
		require.NoError(t, err, "%s", statement.sql)
	}

	require.NoError(t, tx.Commit(t.Context()))
}

// unitsOf sets up, on the fixture's party, a round of the units.
func (f *unitsFixture) unitsOf(t *testing.T) unitsRound {
	t.Helper()

	racing, failing := f.racingOf(t)

	return unitsRound{racing: racing, held: f.heldOf(t), waiting: heldWaiting, failing: failing}
}

// racingOf are the racing units of a round, each over rows of its own: a
// fresh intent, an undecided transaction to approve, an approved one to
// adopt a signing attempt of, and three signing ones under running
// attempts, to store a result of, to complete and to fail, and the one to
// fail.
func (f *unitsFixture) racingOf(t *testing.T) (map[string]func(ctx context.Context) error, ids.IntentID) {
	t.Helper()

	party := f.party
	service := func(name string) *transactionservice.Announcements { return transactions(f.units[name]) }
	candidate := f.intentOf(t)
	undecided := f.transactionIn(t, party, transactiondomain.StatePendingDecision, "")
	approved := f.transactionIn(t, party, transactiondomain.StateApproved, "")
	signed := f.transactionIn(t, party, transactiondomain.StateSigning, account.AttemptStateRunning)
	completing := f.transactionIn(t, party, transactiondomain.StateSigning, account.AttemptStateRunning)
	failing := f.transactionIn(t, party, transactiondomain.StateSigning, account.AttemptStateRunning)
	attemptID := newAttemptID()
	request := []byte("a signing request " + attemptID.String())
	result := []byte("the signed payload " + signed.IntentID.String())

	return map[string]func(ctx context.Context) error{
		unitIngress: func(ctx context.Context) error {
			_, err := service(unitIngress).Announce(ctx, candidate)

			return err
		},
		unitApproval: func(ctx context.Context) error {
			_, err := f.decision.DecideAuthenticated(ctx, auth.Principal{}, transactionservice.DecideDTO{
				TransactionID: undecided.IntentID.UUID(), Decision: transactiondomain.DecisionApproved.String(),
			})

			return err
		},
		unitAdoption: func(ctx context.Context) error {
			_, err := service(unitAdoption).AdoptSigning(ctx, f.adoption(approved.IntentID, attemptID, request))

			return err
		},
		unitResult: func(ctx context.Context) error {
			return service(unitResult).CompleteSigning(ctx, transactionservice.ResultDTO{
				IntentID: signed.IntentID, AttemptID: signed.SigningAttemptID, Result: result,
				RawTransaction:  []byte("raw " + signed.IntentID.String()),
				TransactionHash: "0x" + signed.IntentID.String(), Form: chain.FormTransaction,
			})
		},
		unitParticipation: func(ctx context.Context) error {
			return service(unitParticipation).CompleteParticipation(ctx, completing.IntentID,
				completing.SigningAttemptID)
		},
		unitFailSigning: func(ctx context.Context) error {
			_, err := service(unitFailSigning).FailSigning(ctx, failing.SigningAttemptID, account.AttemptStateFailed,
				"SIGNING_FAILED")

			return err
		},
	}, failing.IntentID
}

// heldOf are the units of the vault and of another account in it started
// while the switch holds its rows: the abort of the account's try, an admission of a later try, the
// adoption of a self-test of the try, the storing unit of a backup round,
// and the acceptance of a key generation's certificate of another account
// of the vault, after that generation's attempt of one kind failed and its
// attempt of the other succeeded, and before its activation; the
// lifecycle of a self-test of the try and the try sweep wait for nothing
// the switch holds.
func (f *unitsFixture) heldOf(t *testing.T) map[string]func(ctx context.Context) error {
	t.Helper()

	party := f.party
	unit := f.units
	try := f.restoration
	selfTestID := f.selfTestOf(t)
	admission := f.world.Admission(f.world.Manifest(2), newAttemptID())
	start := f.world.RoundStart(t)
	generation := f.generationOf(t, unit[unitGeneration])
	request := f.selfTestRequest(t, party)

	held := map[string]func(ctx context.Context) error{
		unitAbort: func(ctx context.Context) error {
			return f.world.Transfers(t, unit[unitAbort]).Abort(ctx, pairing.CeremonyAbort{
				AttemptID: try.AttemptID, AccountID: f.world.Account.ID, AccountManifestHash: try.Manifest.Hash(),
			})
		},
		unitAdmission: func(ctx context.Context) error {
			_, err := f.world.Transfers(t, unit[unitAdmission]).AdmitManifest(ctx, admission)

			return err
		},
		unitSelfTest: func(ctx context.Context) error {
			admitted, err := selfTestsOf(t, unit[unitSelfTest], selfTestSeams{}).Admit(ctx, request)
			if err == nil && admitted.Attempt == nil &&
				(admitted.Refusal == nil || admitted.Refusal.Reason != transfer.ReasonTryGone) {
				err = fmt.Errorf("%w: refusal %+v, silent %q", errUnexpectedOutcome, admitted.Refusal, admitted.Silent)
			}

			return err
		},
		unitRound: func(ctx context.Context) error {
			_, err := f.world.Rounds(t, unit[unitRound]).Start(ctx, start)

			return err
		},
		unitGeneration: generation,
		unitLifecycle: func(ctx context.Context) error {
			lifecycle := selfTestsOf(t, unit[unitLifecycle], selfTestSeams{})
			_, err := lifecycle.Fail(ctx, selfTestID, account.AttemptStateFailed, "SELF_TEST_FAILED")

			return err
		},
		unitSweep: func(ctx context.Context) error {
			sweeper := unit[unitSweep].Worker

			return postgres.NewManager(sweeper).Do(ctx, func(ctx context.Context) error {
				_, err := postgres.NewTransferRepo(sweeper).ExpireSweep(ctx, time.Now().UTC(), 64)

				return err
			})
		},
	}

	return held
}

// heldWaiting is how many held units wait for the vault row: the abort, the
// admission, the self-test adoption, the round's storing unit and the
// acceptance of the other account's certificate.
const heldWaiting = 5

// selfTestOf is a self-test of the try the round restored.
func (f *unitsFixture) selfTestOf(t *testing.T) ids.AttemptID {
	t.Helper()

	var attemptID uuid.UUID
	require.NoError(t, f.party.Database.Owner.QueryRow(t.Context(),
		"SELECT attempt_id FROM transfer_self_tests ORDER BY attempt_id LIMIT 1").Scan(&attemptID))

	return ids.AttemptID(attemptID)
}

// generationOf stores a key generation of another account of the vault at
// key epoch 0, provisioning, with a pending attempt of each kind, and is
// that generation's steps one after the other: its activation attempt
// fails, its key generation attempt succeeds with a pending share, the node
// accepts its certificate, and the certificate activates it.
func (f *unitsFixture) generationOf(t *testing.T, own *transfertest.Party) func(ctx context.Context) error {
	t.Helper()

	party := f.party
	manifest := f.world.Account.Manifest
	manifest.AccountID = uuid.Must(uuid.NewV7())
	accountID := ids.AccountID(manifest.AccountID)
	now := time.Now().UTC().Truncate(time.Millisecond)

	row, err := account.NewAccount(f.world.VaultID(), manifest, now)
	require.NoError(t, err)

	require.NoError(t, postgres.NewManager(party.Owner).Do(t.Context(), func(ctx context.Context) error {
		_, _, createErr := postgres.NewAccountRepo(party.Owner).Create(ctx, row, &account.Epoch{
			AccountID: accountID, KeyEpoch: 0, State: account.EpochStatePreparing, CreatedAt: now, UpdatedAt: now,
		})

		return createErr
	}))

	failing := f.attemptOf(t, accountID, account.AttemptKindActivation)
	succeeding := f.attemptOf(t, accountID, account.AttemptKindDKG)
	sealed := []byte("a sealed share of " + accountID.String())
	certificate := []byte("the certificate of " + accountID.String())
	certificateHash := artifact.Hash(certificate)
	publicKey := f.world.Account.Certificate.PublicKey

	return func(ctx context.Context) error {
		generation := ceremonies(own)

		_, err := generation.Fail(ctx, failing, account.AttemptStateFailed, "ACTIVATION_FAILED")
		if err != nil {
			return err
		}

		_, err = generation.Succeed(ctx, accountservice.Outcome{
			AttemptID: succeeding,
			Response: artifact.Response{
				Canonical:         []byte("a key attestation of " + accountID.String()),
				IdentitySignature: make([]byte, 64), QuorumSignature: nil,
			},
			Material: &account.Material{
				AccountID: accountID, KeyEpoch: 0, State: account.MaterialStatePending, SealedBytes: sealed,
				SealedHash: artifact.Hash(sealed), PublicKey: publicKey, Suite: manifest.Protocol.Suite,
				BackendVersion: manifest.Protocol.BackendVersion, CreatedAt: now, UpdatedAt: now,
			},
			EpochState: account.EpochStateMaterialPending, AuditEvent: audit.EventTypeKeyAttestationEmitted,
		})
		if err != nil {
			return err
		}

		_, err = generation.Accept(ctx, accountservice.Certification{
			AccountID: accountID, KeyEpoch: 0, AccountManifestHash: manifest.Hash(),
			CertificateBytes: certificate, CertificateHash: certificateHash,
		})
		if err != nil {
			return err
		}

		return generation.Activate(ctx, accountservice.Activation{
			AccountID: accountID, KeyEpoch: 0, CertificateHash: certificateHash, PublicKey: publicKey,
			Address: f.world.Account.Certificate.Address,
		})
	}
}

// attemptOf stores on the fixture's party a pending attempt of kind of
// accountID at key epoch 0 and returns it.
func (f *unitsFixture) attemptOf(t *testing.T, accountID ids.AccountID, kind account.AttemptKind) ids.AttemptID {
	t.Helper()

	now := time.Now().UTC().Truncate(time.Millisecond)
	attemptID := newAttemptID()
	request := []byte("an attempt request " + attemptID.String())

	attempt, err := account.NewAttempt(account.AttemptParams{
		AttemptID: attemptID, AccountID: accountID, KeyEpoch: 0, Kind: kind,
		RequestBytes: request, RequestHash: artifact.Hash(request), ExpiresAt: now.Add(time.Hour),
	}, now)
	require.NoError(t, err)

	inserted, err := postgres.NewCeremonyAttemptRepo(f.party.Owner).Insert(t.Context(), attempt)
	require.NoError(t, err)
	require.True(t, inserted)

	return attemptID
}

// heldState is the account row's state at key epoch 0, as a round of the
// switch starts from.
type heldState struct {
	manifest    []byte
	hash        string
	certificate string
}

// startState reads party's account row as the round starts from it.
func (s switching) startState(t *testing.T, party *transfertest.Party) heldState {
	t.Helper()

	var state heldState
	require.NoError(t, party.Database.Owner.QueryRow(t.Context(), `
		SELECT manifest_canonical, account_manifest_hash, active_certificate_hash FROM accounts
		WHERE account_id = $1 AND key_epoch = 0`, s.world.Account.ID.UUID()).
		Scan(&state.manifest, &state.hash, &state.certificate))

	return state
}

// moveBack puts party's account back on key epoch 0, as its owner: the
// account row, epoch and share at key epoch 0 as they were, and the rows of
// the final's key epoch but its audit event gone, so the switch runs again.
func (s switching) moveBack(t *testing.T, party *transfertest.Party, state heldState) {
	t.Helper()

	tx, err := party.Database.Owner.Begin(t.Context())
	require.NoError(t, err)

	accountID := s.world.Account.ID.UUID()

	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE accounts SET key_epoch = 0, manifest_canonical = $2, account_manifest_hash = $3,
			active_certificate_hash = $4 WHERE account_id = $1`,
			[]any{accountID, state.manifest, state.hash, state.certificate}},
		{"DELETE FROM account_certificates WHERE account_id = $1 AND key_epoch = 1", []any{accountID}},
		{"DELETE FROM key_material WHERE account_id = $1 AND key_epoch = 1", []any{accountID}},
		{"DELETE FROM account_epochs WHERE account_id = $1 AND key_epoch = 1", []any{accountID}},
		{"UPDATE account_epochs SET state = 'active' WHERE account_id = $1 AND key_epoch = 0", []any{accountID}},
		{"UPDATE key_material SET state = 'active' WHERE account_id = $1 AND key_epoch = 0", []any{accountID}},
		{"DELETE FROM account_history WHERE account_id = $1 AND key_epoch = 1", []any{accountID}},
	} {
		_, err = tx.Exec(t.Context(), statement.sql, statement.args...)
		require.NoError(t, err, "%s", statement.sql)
	}

	require.NoError(t, tx.Commit(t.Context()))
}

// The switch, held after its account row lock, and the units of the
// account and its vault all finish, round after round, and none ends in a
// deadlock. The racing units take the account row's key share for their
// audit event while they hold a transaction or attempt row and the audit
// chain; the switch's FOR NO KEY UPDATE leaves the share free, so they
// finish while it holds the row. The end of a signing attempt takes the
// account row FOR SHARE first and waits for the switch holding nothing. The
// held units wait for the vault row the switch holds, or for nothing it
// holds, and finish after it.
func TestTheSwitchAndTheUnitsOfItsVaultAllFinish(t *testing.T) {
	t.Parallel()

	fixture := newUnitsFixture(t)

	for round := range 50 {
		fixture.prepare(t, round)
		fixture.round(t, round, racingUnits())
	}
}

// round is one round of the switch and the units, the racing ones narrowed
// to those named.
func (f *unitsFixture) round(t *testing.T, round int, racing []string) {
	t.Helper()

	units := f.unitsOf(t)
	pool := f.observer

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	var (
		mu      sync.Mutex
		results = map[string]error{}
		running sync.WaitGroup
		pending = map[string]bool{}
	)

	run := func(name string, unit func(ctx context.Context) error) {
		defer running.Done()

		err := unit(ctx)

		mu.Lock()
		results[name] = err
		delete(pending, name)
		mu.Unlock()
	}

	params := f.world.SwitchesParams(t, f.party)
	params.Accounts = &steppedSwitchAccounts{
		AccountSwitcher: params.Accounts,
		held: func(unit context.Context) bool {
			for _, name := range racing {
				pending[name] = true
			}

			running.Add(len(racing) + len(units.held))

			for _, name := range racing {
				go run(name, units.racing[name])
			}

			for name, fn := range units.held {
				go run(name, fn)
			}

			// The switch goes on once every racing unit finished or waits on
			// a lock, and every held unit of the vault waits on the vault row.
			for {
				mu.Lock()
				blocked := len(pending)
				mu.Unlock()

				if lockWaiters(unit, pool, f.party) >= units.waiting+blocked {
					return true
				}

				select {
				case <-time.After(10 * time.Millisecond):
				case <-unit.Done():
					mu.Lock()
					t.Logf("round %d: the units never all waited; finished: %v", round, results)
					mu.Unlock()

					return false
				}
			}
		},
	}

	switched, err := transfertest.ComposeSwitches(t, params).Take(ctx, f.world.Account.ID, frameOf(f.final))

	running.Wait()

	require.False(t, isDeadlock(err), "round %d: the switch ended in a deadlock: %v", round, err)
	require.NoError(t, err, "round %d: the switch did not finish", round)
	require.Equal(t, transfer.SwitchOutcomeSwitched, switched.Outcome, "round %d", round)

	for name, unitErr := range results {
		require.False(t, isDeadlock(unitErr), "round %d: %s ended in a deadlock: %v", round, name, unitErr)
		require.NoError(t, unitErr, "round %d: %s did not finish", round, name)
	}

	if slices.Contains(racing, unitFailSigning) {
		f.requireClosedAfterTheSwitch(t, round, units.failing)
	}
}

// requireClosedAfterTheSwitch checks how the transaction whose attempt the
// end of a signing attempt failed ends. The unit starts while the switch
// holds the account row and waits for it there, so it ends the attempt after
// the switch committed and closes the transaction, bound to key epoch 0,
// with account.key_epoch_changed. An attempt that failed before the switch
// ends the same: the switch closes a signing transaction of another key
// epoch whose attempt ended without success, under the same code.
func (f *unitsFixture) requireClosedAfterTheSwitch(t *testing.T, round int, failing ids.IntentID) {
	t.Helper()

	var state, code string
	require.NoError(t, f.party.Database.Owner.QueryRow(t.Context(),
		"SELECT state, coalesce(failure_code, '') FROM transactions WHERE intent_id = $1", failing.UUID()).
		Scan(&state, &code))
	require.Equal(t, string(transactiondomain.StateFailed), state,
		"round %d: the transaction of the failed attempt stayed %s", round, state)
	require.Equal(t, transactiondomain.ReasonKeyEpochChanged, code, "round %d", round)
}
