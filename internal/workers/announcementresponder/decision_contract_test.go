package announcementresponder_test

import (
	"context"
	"testing"
	"time"

	dcrsecp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/gokern/null"
	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/canonical"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/bitcoin"
	coreidentity "github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/entrypoints/signer"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/testutil/authtest"
	"github.com/vilna-io/vks-signer/internal/testutil/waittest"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// The seam between the two processes, with nothing faked across it.
//
// Everywhere else in this package the application services are doubles that
// hand back byte strings a test wrote by hand, and everywhere in the two
// application packages the worker does not exist at all. The one thing neither
// side can state is the thing the whole delivery rests on: the bytes the API
// process signed and committed are the bytes the signer process puts on the
// wire, unchanged, without a second signature and without a second write.
//
// So the REAL services run here, over deterministic in-memory doubles of the
// ports they own (one store, one clock, one identity), and the REAL worker
// runs over them. What is faked is storage and the native backend; what is not
// faked is anything between a manager's decision and a Hub's frame.
//
// No database, no subprocess and no Hub transport: reconnects, restarts and
// real Postgres are the qualification harness's subject, not this file's.

// seamNow is this file's fixed instant. It is the harness's own, so a control
// built by the shared fixture and a row written by the real services view
// one moment.
func seamNow() time.Time { return testNow() }

// ── the API process's identity custodian ─────────────────────────────────

// seamIdentity signs a manager's decision with a real identity key, and can be
// SEALED once the decision is committed.
//
// It is one of the fixture vault's own participants, because the vault gate
// this seam now runs for real — vaultservice.enrolled — refuses a manifest
// whose roster does not name this signer under the fingerprints it actually
// holds. The encryption fingerprint is the one the manifest itself pins; no
// encryption key stands behind it in this file, and none is needed: the relay
// here is the package's own double, and sealing is not this seam's subject.
//
// Sealing is the mechanism behind "the worker never re-signs". A worker that
// rebuilt an artifact would have to ask for a signature, and after the seal
// there is none to be had: the call is refused and counted, so the test fails
// on the refusal AND on the count rather than on a byte comparison that a
// deterministic re-signature would pass.
type seamIdentity struct {
	signerID              ids.SignerID
	public                coreidentity.PublicKey
	private               coreidentity.PrivateKey
	encryptionFingerprint coreidentity.Fingerprint

	signCalls int
	sealed    bool
}

var errSealedIdentity = werr.Wrapf(
	errorz.BackendFailure,
	"the signer process asked the API process's custodian for a signature",
)

func newSeamIdentity(t *testing.T, sample *fixture) *seamIdentity {
	t.Helper()

	self := sample.signerID

	return &seamIdentity{
		signerID:              self,
		public:                sample.publics[self],
		private:               sample.identities[self],
		encryptionFingerprint: sample.vaultManifest.Participants[0].EncryptionKeyFingerprint,
		signCalls:             0,
		sealed:                false,
	}
}

func (i *seamIdentity) Metadata(context.Context) (domainsigner.Identity, error) {
	return domainsigner.Identity{
		SignerID:              i.signerID,
		PartyName:             ids.PartyName(i.signerID),
		IdentityPublicKey:     i.public,
		IdentityFingerprint:   i.public.Fingerprint(),
		EncryptionFingerprint: i.encryptionFingerprint,
	}, nil
}

func (i *seamIdentity) SignVaultDecisionCanonical(
	_ context.Context, value domainsigner.VaultDecisionCanonical,
) ([]byte, error) {
	return i.sign(canonical.DomainVaultAcceptance, value)
}

func (i *seamIdentity) SignTransactionDecisionCanonical(
	_ context.Context, value domainsigner.TransactionDecisionCanonical,
) ([]byte, error) {
	return i.sign(canonical.DomainTransactionApproval, value)
}

func (i *seamIdentity) SignCertificateAcceptance(
	_ context.Context, value domainsigner.CertificateAcceptanceCanonical,
) ([]byte, error) {
	return i.sign(canonical.DomainCertificateAcceptance, value)
}

func (i *seamIdentity) sign(domain canonical.Domain, value []byte) ([]byte, error) {
	i.signCalls++

	if i.sealed {
		return nil, errSealedIdentity
	}

	return coreidentity.Sign(i.private, domain, value)
}

// seal closes the custodian. Every later request is refused and counted.
//
// It guards the two halves differently. vaultservice.Announcements and the
// transaction decision service both hold this custodian, so an Announce that
// decided or re-signed IS reachable and the seal catches it. The transaction
// announcements port keeps the custodian only for the Metadata the
// stored-approval verification reads, so on that half the seal guards a
// different thing: the signing path may READ the public identity and must
// never PRODUCE a signature, which the signCalls count states.
func (i *seamIdentity) seal() { i.sealed = true }

// ── the storage the two processes share ──────────────────────────────────

// seamManager is the transaction boundary. It runs the closure and nothing
// else: no failure is injected in this file, so there is no rollback to model
// — the two application packages' own doubles cover that, against their own
// services.
type seamManager struct{}

func (seamManager) Do(ctx context.Context, fn func(context.Context) error) error { return fn(ctx) }

func (seamManager) DoConsistentRead(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}

// seamStore is one signer's rows: the vault, the transaction, the attempt and
// the account the view step reads, plus a count of every write that
// reached any of them. The counts are what let a test say "the delivery wrote
// nothing" as a fact.
type seamStore struct {
	vault     *vault.Vault
	txn       *transactiondomain.Transaction
	attempt   *account.Attempt
	described *account.Account

	writes int
}

// ── the invitation reads ─────────────────────────────────────────────────

// seamInvitations reads the one vault row as the managers' list and the
// node's memory see it: the invitation to its first version, and no account
// or backup round.
type seamInvitations struct {
	store *seamStore
}

func (seamInvitations) ConfirmedRounds(context.Context, ids.VaultID) ([]backup.ConfirmedRound, error) {
	return nil, nil
}

func (seamInvitations) HeldIssues(context.Context, ids.VaultID, ids.SignerID) (backup.HeldIssues, error) {
	return backup.HeldIssues{}, nil
}

func (s seamInvitations) LoadMemory(context.Context, ids.VaultID) (vault.Memory, error) {
	return vault.Memory{Vault: s.store.vault.Clone()}, nil
}

func (s seamInvitations) SelectInvitations(
	context.Context, paging.PagerSQL, vault.InvitationQuery,
) ([]vault.InvitationRow, error) {
	value := s.store.vault
	if value == nil {
		return nil, nil
	}

	shown := vault.ShownState(value.State)
	if value.State == vault.StateInvited {
		shown = vault.ShownStatePending
	}

	return []vault.InvitationRow{{
		InvitationID: ids.InvitationID(value.VaultID), Kind: vault.InvitationKindVault, VaultID: value.VaultID,
		VaultHash: value.VaultHash, Sequence: 0, ShownState: shown,
		ReceivedAt: value.ReceivedAt, ExpiresAt: value.ExpiresAt,
	}}, nil
}

func (seamInvitations) CountInvitations(context.Context, vault.InvitationQuery) (int64, error) {
	return 0, nil
}

// GetInvitation is the invitation to the one vault row's first version.
func (s seamInvitations) GetInvitation(context.Context, ids.InvitationID) (vault.Invitation, bool, error) {
	value := s.store.vault
	if value == nil {
		return vault.Invitation{}, false, nil
	}

	return vault.Invitation{
		InvitationID: ids.InvitationID(value.VaultID), VaultID: value.VaultID, VaultHash: value.VaultHash,
		Kind: vault.InvitationKindVault, ExpiresAt: value.ExpiresAt, ReceivedAt: value.ReceivedAt,
	}, true, nil
}

// SetManagerDecision and AddKnown are never reached: the seam holds no later
// version.
func (seamInvitations) SetManagerDecision(context.Context, vault.Invitation) (int64, error) {
	return 0, werr.Wrapf(errorz.BackendFailure, "the seam holds no later version")
}

func (seamInvitations) SetRevocation(context.Context, vault.Invitation) (int64, error) {
	return 0, werr.Wrapf(errorz.BackendFailure, "the seam holds no later version")
}

func (seamInvitations) InsertRemovalRecord(context.Context, ids.VaultID, vault.RemovalRecord) (bool, error) {
	return false, werr.Wrapf(errorz.BackendFailure, "the seam holds no later version")
}

func (seamInvitations) AddKnown(context.Context, ids.VaultID, []vault.KnownParticipant, time.Time) error {
	return werr.Wrapf(errorz.BackendFailure, "the seam holds no later version")
}

func (seamInvitations) SelectByVaultID(context.Context, ids.VaultID) ([]*account.Account, error) {
	return nil, nil
}

// ── the vault repository ─────────────────────────────────────────────────

// Insert answers the ways the real repository does: a fresh row is written, a
// byte-identical redelivery converges on what is there, and a vault identity
// reused with different bytes is the VaultImmutableMismatch the announce path
// classifies as a conflict.
func (s *seamStore) Insert(_ context.Context, value *vault.Vault) (bool, error) {
	if s.vault == nil {
		s.vault = value.Clone()
		s.writes++

		return true, nil
	}

	if s.vault.VaultID == value.VaultID {
		if s.vault.SameImmutableInput(value) {
			return false, nil
		}

		return false, werr.Wrapf(errorz.VaultImmutableMismatch, "vault id was reused with different immutable input")
	}

	if s.vault.SameManifest(value) {
		return false, nil
	}

	return false, werr.Wrapf(errorz.VaultImmutableMismatch, "vault hash was reused by a different manifest")
}

func (s *seamStore) GetByVaultID(context.Context, ids.VaultID) (*vault.Vault, bool, error) {
	return s.vault.Clone(), s.vault.Clone() != nil, nil
}

func (s *seamStore) GetByVaultHash(
	_ context.Context, vaultHash string,
) (*vault.Vault, bool, error) {
	if s.vault == nil || s.vault.VaultHash != vaultHash {
		return nil, false, nil
	}

	return s.vault.Clone(), s.vault.Clone() != nil, nil
}

func (s *seamStore) GetLockByVaultID(
	ctx context.Context, vaultID ids.VaultID,
) (*vault.Vault, bool, error) {
	return s.GetByVaultID(ctx, vaultID)
}

func (s *seamStore) UpdateDecision(_ context.Context, value *vault.Vault) (int64, error) {
	s.vault = value.Clone()
	s.writes++

	return 1, nil
}

func (*seamStore) SelectAll(context.Context, paging.PagerSQL, ...vault.State) ([]*vault.Vault, error) {
	panic("the seam reads no vault page")
}

func (*seamStore) Count(context.Context, ...vault.State) (int64, error) {
	panic("the seam counts no vaults")
}

// ── the transaction repository ───────────────────────────────────────────

// seamTransactions is the transaction half of the same store. It is a distinct
// type because both halves declare Insert, GetLockBy… and UpdateDecision over
// their own aggregate, and one value cannot carry two of each.
type seamTransactions struct{ store *seamStore }

func (s seamTransactions) Insert(
	_ context.Context, value *transactiondomain.Transaction,
) (bool, error) {
	held := s.store.txn

	if held != nil && held.IntentID == value.IntentID {
		if held.SameImmutableInput(value) {
			return false, nil
		}

		return false, werr.Wrapf(
			errorz.TransactionImmutableMismatch,
			"transaction intent conflicts with persisted input",
		)
	}

	s.store.txn = value.Clone()
	s.store.writes++

	return true, nil
}

// GetByIntentID answers on the IDENTIFIER, the way the row is keyed. The
// store holds one transaction, and a double that answered it for every
// identifier would let a test read one intent's row while asking about
// another -- which is exactly what the announce path's record lookup does.
func (s seamTransactions) GetByIntentID(
	_ context.Context, intentID ids.IntentID,
) (*transactiondomain.Transaction, bool, error) {
	if s.store.txn == nil || s.store.txn.IntentID != intentID {
		return nil, false, nil
	}

	return s.store.txn.Clone(), s.store.txn.Clone() != nil, nil
}

func (s seamTransactions) GetLockByIntentID(
	ctx context.Context, intentID ids.IntentID,
) (*transactiondomain.Transaction, bool, error) {
	return s.GetByIntentID(ctx, intentID)
}

func (s seamTransactions) UpdateDecision(
	_ context.Context, value *transactiondomain.Transaction,
) (int64, error) {
	s.store.txn = value.Clone()
	s.store.writes++

	return 1, nil
}

// UpdateSigningAttempt is the compare-and-set the real statement performs: it
// matches on the attempt the caller read under its own lock, so a row somebody
// else repointed first matches nothing.
func (s seamTransactions) UpdateSigningAttempt(
	_ context.Context, value *transactiondomain.Transaction, previous ids.AttemptID,
) (int64, error) {
	if s.store.txn == nil || s.store.txn.SigningAttemptID != previous {
		return 0, nil
	}

	s.store.txn = value.Clone()
	s.store.writes++

	return 1, nil
}

func (seamTransactions) UpdateParticipation(
	context.Context,
	*transactiondomain.Transaction,
	ids.AttemptID,
) (int64, error) {
	panic("not exercised by decision seam")
}

func (s seamTransactions) UpdateResult(
	_ context.Context, value *transactiondomain.Transaction, _ ids.AttemptID,
) (int64, error) {
	s.store.txn = value.Clone()
	s.store.writes++

	return 1, nil
}

func (seamTransactions) SelectAll(
	context.Context, paging.PagerSQL, ...transactiondomain.State,
) ([]*transactiondomain.Transaction, error) {
	panic("the seam reads no transaction page")
}

func (seamTransactions) Count(context.Context, ...transactiondomain.State) (int64, error) {
	panic("the seam counts no transactions")
}

func (seamTransactions) GetBySigningAttempt(
	context.Context, ids.AttemptID,
) (*transactiondomain.Transaction, bool, error) {
	panic("the seam ends no signing attempt")
}

func (seamTransactions) UpdateFailure(
	context.Context, *transactiondomain.Transaction, transactiondomain.State,
) (int64, error) {
	panic("the seam ends no signing attempt")
}

// ── the adopted-attempt table ────────────────────────────────────────────

type seamAttempts struct{ store *seamStore }

func (s seamAttempts) Insert(_ context.Context, value *account.Attempt) (bool, error) {
	if s.store.attempt != nil && s.store.attempt.AttemptID == value.AttemptID {
		return false, nil
	}

	s.store.attempt = value.Clone()
	s.store.writes++

	return true, nil
}

func (s seamAttempts) GetByAttemptID(
	_ context.Context, attemptID ids.AttemptID,
) (*account.Attempt, bool, error) {
	if s.store.attempt == nil || s.store.attempt.AttemptID != attemptID {
		return nil, false, nil
	}

	return s.store.attempt.Clone(), s.store.attempt.Clone() != nil, nil
}

func (s seamAttempts) GetLockByAttemptID(
	ctx context.Context, attemptID ids.AttemptID,
) (*account.Attempt, bool, error) {
	return s.GetByAttemptID(ctx, attemptID)
}

func (s seamAttempts) UpdateOutcome(_ context.Context, value *account.Attempt) (int64, error) {
	if s.store.attempt == nil || s.store.attempt.AttemptID != value.AttemptID {
		return 0, nil
	}

	s.store.attempt = value.Clone()
	s.store.writes++

	return 1, nil
}

// ── the account the describe step reads ──────────────────────────────────

// seamAccounts is the one read the transaction announcements' view step
// makes: the account row behind the intent, active, exactly as this signer
// committed it.
type seamAccounts struct{ store *seamStore }

func (s seamAccounts) GetByAccountID(
	context.Context, ids.AccountID,
) (*account.Account, bool, error) {
	return s.store.described.Clone(), s.store.described.Clone() != nil, nil
}

func (seamAccounts) GetShareLock(context.Context, ids.AccountID) (*account.Account, bool, error) {
	panic("the seam ends no signing attempt")
}

// ── the audit chain ──────────────────────────────────────────────────────

type seamAudit struct{ appended []audit.EventType }

func (a *seamAudit) Append(
	_ context.Context, _ audit.Subject, eventType audit.EventType, payloadHash string, _ time.Time,
) (*audit.Event, error) {
	a.appended = append(a.appended, eventType)

	return &audit.Event{EventType: eventType, EventPayloadHash: payloadHash}, nil
}

func (a *seamAudit) AppendIfLatestDiffers(
	ctx context.Context,
	subject audit.Subject,
	eventType audit.EventType,
	payloadHash string,
	occurredAt time.Time,
) (*audit.Event, error) {
	return a.Append(ctx, subject, eventType, payloadHash, occurredAt)
}

// ── the chain families, counted ──────────────────────────────────────────

// familyCalls counts what the chain seam was ASKED, per method. It is what
// lets a test say "the family judged these bytes once" as a fact rather than
// as an inference from a frame that looks the same twice.
type familyCalls struct {
	view      int
	prepare   int
	newIntent int
}

// countingFamily is a real family with a tally in front of it. It delegates
// every answer -- the point is the real judgement, counted, not a stub that
// could agree with the test by construction.
type countingFamily struct {
	inner chain.Family
	calls *familyCalls
}

func (f countingFamily) ID() protocol.Family { return f.inner.ID() }

func (f countingFamily) Networks(format protocol.AddressFormat) (chain.NetworkSet, bool) {
	return f.inner.Networks(format)
}

func (f countingFamily) DeriveAddress(acc chain.Account) (string, error) {
	return f.inner.DeriveAddress(acc)
}

func (f countingFamily) NewIntent(chainGID string, params chain.Params) (chain.Intent, error) {
	f.calls.newIntent++

	return f.inner.NewIntent(chainGID, params)
}

func (f countingFamily) Deadline(intent chain.Intent, createdAtUnixMs int64) (int64, bool) {
	return f.inner.Deadline(intent, createdAtUnixMs)
}

func (f countingFamily) Prepare(acc chain.Account, intent chain.Intent) (chain.SigningPlan, error) {
	f.calls.prepare++

	return f.inner.Prepare(acc, intent)
}

func (f countingFamily) Actions() []protocol.IntentKind { return f.inner.Actions() }

func (f countingFamily) View(acc chain.Account, intent chain.Intent) (chain.View, error) {
	f.calls.view++

	return f.inner.View(acc, intent)
}

func (f countingFamily) Assemble(
	intent chain.Intent, plan chain.SigningPlan, sigs []chain.Signature,
) (chain.Assembled, error) {
	return f.inner.Assemble(intent, plan, sigs)
}

// countedChains is testChains with one tally shared by every family in it.
func countedChains(calls *familyCalls) chain.Set {
	counted := make(chain.Set, len(testChains))
	for id, family := range testChains {
		counted[id] = countingFamily{inner: family, calls: calls}
	}

	return counted
}

// ── the seam itself ──────────────────────────────────────────────────────

// seam is one signer: the API process's two decision services and the signer
// process's worker, over ONE store.
type seam struct {
	principal    auth.Principal
	worker       *workersannouncementresponder.Worker
	vaults       *vaultservice.Service
	transactions *transactionservice.Service
	identity     *seamIdentity
	store        *seamStore
	audit        *seamAudit
	ceremonies   *workersannouncementresponder.MockCeremonies
	evidence     *fakeEvidence
	execution    *workersannouncementresponder.MockAttemptExecution
	// signingRequests hands every RunSigning request to the test's goroutine.
	signingRequests chan workersannouncementresponder.SigningRequest
	accounts        *fakeAccounts
	// calls counts what the REAL chain families were asked. A refusal
	// answered from the record is a refusal that did not ask them again, and
	// this is what states it.
	calls  *familyCalls
	sample *fixture
}

func newSeam(t *testing.T) *seam {
	t.Helper()

	sample := newFixture(t)
	identity := newSeamIdentity(t, sample)

	// The active account both halves read: the worker's own ingress gate (a
	// decision binds the ACTIVE account and epoch) and the view step's
	// account lookup agree on one row, as they do in production.
	described := sample.activeAccountRow("sha256:seam-certificate")

	store := &seamStore{vault: nil, txn: nil, attempt: nil, described: described, writes: 0}
	manager := seamManager{}
	auditor := &seamAudit{appended: nil}
	ceremonies := workersannouncementresponder.NewMockCeremonies(t)
	evidence := &fakeEvidence{}
	execution := workersannouncementresponder.NewMockAttemptExecution(t)
	signingRequests := make(chan workersannouncementresponder.SigningRequest, 4)

	calls := &familyCalls{view: 0, prepare: 0, newIntent: 0}
	chains := countedChains(calls)

	rows, principal, clock := authtest.NewRows(t, seamNow)
	authorizer := authtest.NewAuthorizer(rows, nil, clock)
	managementVaults, err := vaultservice.New(vaultservice.Params{
		Authorizer:   authorizer,
		Auditor:      auditor,
		DomainMapper: vaultservice.NewDomainMapper(),
		Identity:     identity,
		Manager:      manager,
		Repo:         store,
		Invitations:  seamInvitations{store: store},
		Accounts:     seamInvitations{store: store},
		BackupFacts:  seamInvitations{store: store},
		RespMapper:   vaultservice.NewRespMapper(),
		Now:          seamNow,
	})
	require.NoError(t, err)
	transactions, err := transactionservice.New(transactionservice.Params{
		Authorizer:   authorizer,
		Auditor:      auditor,
		DomainMapper: transactionservice.NewDomainMapper(),
		Identity:     identity,
		Manager:      manager,
		Repo:         seamTransactions{store: store},
		RespMapper:   transactionservice.NewRespMapper(),
		Now:          seamNow,
	})
	require.NoError(t, err)

	accounts := &fakeAccounts{
		value: described.Clone(), getErr: nil,
	}

	self := &seam{
		worker:          nil,
		principal:       principal,
		vaults:          managementVaults,
		transactions:    transactions,
		identity:        identity,
		store:           store,
		audit:           auditor,
		ceremonies:      ceremonies,
		evidence:        evidence,
		execution:       execution,
		accounts:        accounts,
		signingRequests: signingRequests,
		calls:           calls,
		sample:          sample,
	}

	self.worker = workersannouncementresponder.New(workersannouncementresponder.Dependencies{
		Vaults:         vaultservice.NewAnnouncements(manager, store, auditor, identity, seamNow),
		AcceptedVaults: &fakeAcceptedVaults{byHash: nil, later: nil, err: nil},
		Accounts:       accounts,
		Admissions:     new(stubAdmissions),
		Ceremonies:     ceremonies,
		Transactions: signer.ProvideTransactions(
			transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
				Manager:  manager,
				Repo:     seamTransactions{store: store},
				Attempts: seamAttempts{store: store},
				Accounts: seamAccounts{store: store},
				Chains:   chains,
				Identity: identity,
				Auditor:  auditor,
				Now:      seamNow,
			}),
		),
		Evidence:  evidence,
		Execution: execution,
		Relay:     workersannouncementresponder.NewRelay(fakeEnvelopes{}, ceremonies, seamNow),
		Chains:    chains,
		Now:       seamNow,
	})

	return self
}

// announce drives one Hub control through the real worker.
func (s *seam) announce(t *testing.T, control pairing.Control) *pairing.SignerFrame {
	t.Helper()

	frame, err := s.worker.Announce(t.Context(), control, nil)
	require.NoError(t, err)

	return frame
}

// bitcoinAccount retypes the seam's one account as a testnet P2WPKH account,
// with the address its own key derives. Both halves of the seam read the same
// row in production, so both are moved together here.
func (s *seam) bitcoinAccount(t *testing.T) chain.Account {
	t.Helper()

	owner := s.store.described
	owner.AddressFormat = protocol.AddressFormatP2WPKHTestnet
	owner.Family = protocol.FamilyBitcoin

	chainAccount, err := chain.NewAccount(owner.AddressFormat, owner.PublicKey)
	require.NoError(t, err)

	address, err := bitcoin.DeriveAddress(chainAccount)
	require.NoError(t, err)

	owner.Address = null.From(address)
	s.accounts.value = owner.Clone()

	return chainAccount
}

// bitcoinPayload is one spend of inputScript paying this account's own
// address -- the shape both the legitimate and the hostile case share, so the
// ONE thing that differs between them is the script the input carries.
func (s *seam) bitcoinPayload(t *testing.T, inputScript []byte) []byte {
	t.Helper()

	address, err := bitcoin.DeriveAddress(s.bitcoinAccount(t))
	require.NoError(t, err)

	payload, err := bitcoin.EncodeIntent(bitcoin.TxIntent{
		Inputs: []bitcoin.Input{{
			TxID: zeroHex(), Vout: 0, Amount: 100_000, ScriptPubKey: inputScript,
		}},
		To: address, Amount: 80_000, Change: 10_000,
	})
	require.NoError(t, err)

	return payload
}

// ownBitcoinPayload spends an input this account's own key derives.
func (s *seam) ownBitcoinPayload(t *testing.T) []byte {
	t.Helper()

	own, err := bitcoin.ScriptPubKeyOf(s.bitcoinAccount(t))
	require.NoError(t, err)

	return s.bitcoinPayload(t, own)
}

// foreignBitcoinIntent is the hostile announcement: this account's own format,
// a fresh key that is NOT this account's, and therefore an input the family
// refuses as another account's to spend.
func (s *seam) foreignBitcoinIntent(t *testing.T) *artifacts.TransactionIntent {
	t.Helper()

	foreignKey, err := dcrsecp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	foreignAccount, err := chain.NewAccount(
		protocol.AddressFormatP2WPKHTestnet, foreignKey.PubKey().SerializeUncompressed())
	require.NoError(t, err)

	foreign, err := bitcoin.ScriptPubKeyOf(foreignAccount)
	require.NoError(t, err)

	intent := s.sample.intent()
	intent.ChainGID = "bip122:000000000933ea01ad0ee984209779ba"
	intent.Payload = s.bitcoinPayload(t, foreign)
	require.NoError(t, intent.Validate())

	return intent
}

// committedVault walks the whole loop up to the manager's decision: the Hub
// announces a vault manifest, the signer process stores it, and the manager
// accepts it through the API process's own service.
func (s *seam) committedVault(t *testing.T) *vault.Vault {
	t.Helper()

	require.Nil(t, s.announce(t, s.sample.vaultControl()),
		"an undecided vault was answered")
	require.NotNil(t, s.store.vault, "the announcement stored no vault")

	_, err := s.vaults.DecideAuthenticated(t.Context(), s.principal, vaultservice.DecideDTO{
		VaultID: s.store.vault.VaultID.UUID(), Decision: string(vault.DecisionAccepted),
	})
	require.NoError(t, err)

	// An ABSOLUTE count, not a before/after difference. Every "the delivery
	// wrote nothing" assertion below compares this counter against itself, and
	// a counter that never moves satisfies all of them: this is the one place
	// that proves it moves at all. Two writes and no more — the announcement's
	// insert and the decision's update.
	require.Equal(t, 2, s.store.writes,
		"the announcement and the decision did not cost exactly one write each")

	return s.store.vault
}

// committedTransaction is committedVault's twin for a signing intent. The
// vault must already be committed, because the account an intent names is one
// this signer holds against that vault.
func (s *seam) committedTransaction(t *testing.T) *transactiondomain.Transaction {
	t.Helper()

	s.committedVault(t)

	require.Nil(t, s.announce(t, s.sample.decisionControl()),
		"an undecided transaction was answered")
	require.NotNil(t, s.store.txn, "the announcement stored no transaction")

	_, err := s.transactions.DecideAuthenticated(t.Context(), s.principal, transactionservice.DecideDTO{
		TransactionID: s.store.txn.IntentID.UUID(),
		Decision:      string(transactiondomain.DecisionApproved),
	})
	require.NoError(t, err)

	// The vault's two, plus this intent's own insert and update. Same reason
	// as above: the counter has to be live before any test can read a steady
	// one as evidence.
	require.Equal(t, 4, s.store.writes,
		"the announced intent and its decision did not cost exactly one write each")

	// The ROW the decision committed, not its projection: what the seam goes
	// on to assert about is the stored approval's own bytes, which the
	// manager's view publishes only as a hash.
	return s.store.txn.Clone()
}

// requireExactPair asserts the frame carries the two halves of stored, split
// exactly the way they were stored.
func requireExactPair(
	t *testing.T, response *pairing.ControlResponse, stored []byte,
) {
	t.Helper()

	pair, err := artifact.Decode(stored)
	require.NoError(t, err)

	require.Equal(t, pair.Canonical, response.Artifact.Canonical,
		"the frame carries canonical bytes other than the committed ones")
	require.Equal(t, pair.IdentitySignature, response.Artifact.IdentitySignature,
		"the frame carries a signature other than the committed one")
}

// The vault half of the seam: what the API committed is what the worker sends,
// and the custodian is not asked again.
func TestTheWorkerResendsTheExactVaultDecisionTheAPICommitted(t *testing.T) {
	t.Parallel()

	self := newSeam(t)
	decided := self.committedVault(t)

	require.Equal(t, 1, self.identity.signCalls, "the decision did not cost exactly one signature")
	self.identity.seal()

	writes := self.store.writes

	frame := self.announce(t, self.sample.vaultControl())

	response := requireResponse(t, frame, pairing.ResponseVaultAcceptance)
	requireExactPair(t, response, decided.Acceptance.ArtifactBytes)

	require.Equal(t, 1, self.identity.signCalls, "the delivery asked the custodian for a signature")
	require.Equal(t, writes, self.store.writes, "the delivery wrote to the store")

	// And what is on the wire is an acceptance the Hub can verify, so the
	// assertions above are about a real artifact rather than about two equal
	// strings of nonsense.
	acceptance, err := artifacts.DecodeVaultAcceptance(response.Artifact.Canonical)
	require.NoError(t, err)

	acceptance.IdentitySignature = response.Artifact.IdentitySignature
	require.NoError(t, acceptance.Verify(self.identity.public),
		"the frame does not verify as this signer's own acceptance")
	require.Equal(t, self.sample.vaultManifest.Hash(), acceptance.VaultHash)
	require.Equal(t, self.identity.signerID.UUID(), acceptance.SignerID)
}

// A Hub that redelivers gets the same bytes every time and costs nothing.
func TestARepeatedVaultAnnouncementAnswersTheSameBytesAndWritesNothing(t *testing.T) {
	t.Parallel()

	self := newSeam(t)
	self.committedVault(t)

	self.identity.seal()

	writes := self.store.writes
	appended := len(self.audit.appended)

	first := self.announce(t, self.sample.vaultControl())
	second := self.announce(t, self.sample.vaultControl())

	requireExactPair(t, requireResponse(t, first, pairing.ResponseVaultAcceptance),
		self.store.vault.Acceptance.ArtifactBytes)
	require.Equal(t, first.Response.Artifact, second.Response.Artifact,
		"two redeliveries of one decision carried two different byte strings")

	require.Equal(t, writes, self.store.writes, "a redelivery wrote to the store")
	require.Len(t, self.audit.appended, appended, "a redelivery grew the evidence chain")
	require.Equal(t, 1, self.identity.signCalls)
}

// A different manifest under an existing vault identifier must be audited and
// refused as attempt-terminal without overwriting the committed decision.
func TestAVaultAnnouncementWithConflictingBytesIsRefusedAndOverwritesNothing(t *testing.T) {
	t.Parallel()

	self := newSeam(t)
	decided := self.committedVault(t)

	self.identity.seal()

	writes := self.store.writes

	// The same vault id, a different manifest: the window moves, which changes
	// every byte the hash covers and leaves the identity of the vault — the
	// one axis a conflict turns on — exactly as it was.
	conflicting := self.sample.vaultManifest
	conflicting.ExpiresAtUnixMs += int64(time.Minute / time.Millisecond)
	require.NoError(t, conflicting.Validate(), "vks-core does not accept the rewritten manifest")

	frame := self.announce(t, pairing.Control{
		Class: pairing.ControlVaultInvitation, Canonical: conflicting.Canonical(),
	})

	requireRefusal(t, frame, pairing.ErrorStaleAttempt)
	require.Equal(t, []audit.EventType{audit.EventTypeMismatchDetected}, self.evidence.recorded)

	require.Equal(t, writes, self.store.writes, "a refused announcement wrote to the store")
	require.Equal(t, vault.StateAccepted, self.store.vault.State)
	require.Equal(t, decided.Acceptance.ArtifactBytes, self.store.vault.Acceptance.ArtifactBytes,
		"a refused announcement overwrote the committed decision")
	require.Equal(t, self.sample.vaultManifest.Hash(), self.store.vault.VaultHash,
		"a refused announcement overwrote the stored manifest")
}

// The transaction half of the seam, and the same three facts.
func TestTheWorkerResendsTheExactTransactionApprovalTheAPICommitted(t *testing.T) {
	t.Parallel()

	self := newSeam(t)
	decided := self.committedTransaction(t)

	require.Equal(t, 2, self.identity.signCalls,
		"the acceptance and the approval did not cost exactly one signature each")
	self.identity.seal()

	writes := self.store.writes

	first := self.announce(t, self.sample.decisionControl())
	second := self.announce(t, self.sample.decisionControl())

	response := requireResponse(t, first, pairing.ResponseTransactionApproval)
	requireExactPair(t, response, decided.Decision.ArtifactBytes)
	require.Equal(t, first.Response.Artifact, second.Response.Artifact,
		"two redeliveries of one approval carried two different byte strings")

	require.Equal(t, 2, self.identity.signCalls, "the delivery asked the custodian for a signature")
	require.Equal(t, writes, self.store.writes, "the delivery wrote to the store")

	approval, err := artifacts.DecodeTransactionApproval(response.Artifact.Canonical)
	require.NoError(t, err)

	approval.IdentitySignature = response.Artifact.IdentitySignature
	require.NoError(t, approval.Verify(self.identity.public),
		"the frame does not verify as this signer's own approval")
	require.Equal(t, self.sample.intent().Hash(), approval.IntentHash)
	require.Equal(t, self.sample.accountID, approval.AccountID)
	require.Equal(t, self.identity.signerID.UUID(), approval.SignerID)
}

// A finished transaction's canonical result is stored once and replayed
// without rebuilding or rerunning signing. The result payload is not itself
// a manager-signed decision artifact and carries no identity signature.
func TestACompletedSignatureIsAnsweredFromTheStoredResultPayload(t *testing.T) {
	t.Parallel()

	self := newSeam(t)
	self.committedTransaction(t)
	self.identity.seal()

	minted := attemptID(t)

	// The native half answers one signing run with the completed result; the
	// redelivery below must run nothing, so exactly one call is armed.
	self.execution.EXPECT().RunSigning(mock.Anything, mock.Anything).
		Run(func(_ context.Context, request workersannouncementresponder.SigningRequest) {
			self.signingRequests <- request
		}).
		Return(workersannouncementresponder.SigningResult{
			Completed: true, Result: []byte("transaction-result"),
		}, noopRelease, nil).Once()

	signed := self.announce(t, self.sample.signingControl(minted))

	require.Equal(t, []byte("transaction-result"),
		requireResponse(t, signed, pairing.ResponseTransactionResult).Artifact.Canonical)
	waittest.Within(t, self.signingRequests, recordWait, "the attempt did not run exactly once")

	stored := self.store.txn
	require.Equal(t, transactiondomain.StateSigned, stored.State)
	require.Equal(t, minted, stored.SigningAttemptID)
	require.Equal(t, []byte("transaction-result"), stored.Result.PayloadBytes)

	writes := self.store.writes

	resent := self.announce(t, self.sample.signingControl(minted))

	response := requireResponse(t, resent, pairing.ResponseTransactionResult)
	require.Equal(t, stored.Result.PayloadBytes, response.Artifact.Canonical,
		"the redelivery carries a payload other than the stored one")
	require.Empty(t, response.Artifact.IdentitySignature,
		"the result payload is not a signed decision artifact and must carry no signature")

	// Only one RunSigning is armed: a redelivery that signed again would be
	// an unexpected call the mock refuses by name.
	require.Equal(t, writes, self.store.writes, "a redelivery wrote to the store")
	require.Equal(t, 2, self.identity.signCalls, "the signing path asked the custodian for a signature")
}

func (a *seamAudit) AppendWithActor(
	ctx context.Context,
	subject audit.Subject,
	event audit.EventType,
	hash string,
	now time.Time,
	actor audit.Actor,
) (*audit.Event, error) {
	value, err := a.Append(ctx, subject, event, hash, now)
	if value != nil {
		value.ActorKind = audit.ActorKindHuman
		value.Actor = &actor
	}

	return value, err
}

func (f countingFamily) DecodeParams(i chain.Intent) (chain.Params, error) {
	return f.inner.DecodeParams(i)
}
