package accountservice_test

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/canonical"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// The refusals below are made after an insert matched nothing, or was refused
// by a unique index: another transaction stored the row between the read that
// found none and the insert. The stale read is staged by hiding the stored row
// from the read in front of the insert, so the service walks the path a lost
// race walks, against a real database.

// staleAccounts is the account repository as it looks to a transaction that
// read before another one committed: the first reads by id find nothing, and
// the vault's unfinished-account count is zero when the test says so.
type staleAccounts struct {
	accountservice.AccountRepository

	hiddenReads  int
	noUnfinished bool
}

func (s *staleAccounts) GetByAccountID(
	ctx context.Context, accountID ids.AccountID,
) (*account.Account, bool, error) {
	if s.hiddenReads > 0 {
		s.hiddenReads--

		return nil, false, nil
	}

	return s.AccountRepository.GetByAccountID(ctx, accountID)
}

func (s *staleAccounts) CountUnfinishedByVault(ctx context.Context, vaultID ids.VaultID) (int64, error) {
	if s.noUnfinished {
		return 0, nil
	}

	return s.AccountRepository.CountUnfinishedByVault(ctx, vaultID)
}

// lifecycleOver is the admission service of the live fixture over another
// account repository.
func (l *admitLive) lifecycleOver(accounts accountservice.AccountRepository) *accountservice.Lifecycle {
	return accountservice.NewLifecycle(accountservice.LifecycleParams{
		Manager:     l.manager,
		Accounts:    accounts,
		Vaults:      postgres.NewVaultVersionRepo(l.handle),
		Settings:    postgres.NewSettingsRepo(l.handle),
		Auditor:     auditservice.NewChain(postgres.NewAuditEventRepo(l.handle), l.identity),
		Descriptors: admitDescriptors(liveDescriptors()),
		Now:         liveNow,
	})
}

// An account id announced again under another vault, after another admission
// stored it: the row holds different immutable input, and the answer is the
// code the announcement worker reports as a terminal conflict.
func TestAnAccountIdentityReusedAtTheInsertIsRefusedAsAMismatch(t *testing.T) {
	t.Parallel()

	live := newAdmitLive(t, 5)
	first := live.manifestFor(t, live.vaultHash)

	_, err := live.service.Admit(t.Context(), first)
	require.NoError(t, err)

	reused := first
	reused.VaultHash = live.anotherVault(t)
	require.NoError(t, reused.Validate())

	stale := &staleAccounts{AccountRepository: live.barrier.AccountRepository, hiddenReads: 2}

	_, err = live.lifecycleOver(stale).Admit(t.Context(), reused)

	require.ErrorIs(t, err, errorz.AccountImmutableMismatch)
	require.NotErrorIs(t, err, errorz.StorageFailure)
}

// A second account for a vault that already holds an unfinished one is refused
// by the vault's unique index when the count in front of it was stale, and the
// answer is the same one the count gives.
func TestAnAccountInsertRefusedByTheVaultIndexIsRefusedAsInProgress(t *testing.T) {
	t.Parallel()

	live := newAdmitLive(t, 5)

	_, err := live.service.Admit(t.Context(), live.manifestFor(t, live.vaultHash))
	require.NoError(t, err)

	stale := &staleAccounts{AccountRepository: live.barrier.AccountRepository, noUnfinished: true}

	_, err = live.lifecycleOver(stale).Admit(t.Context(), live.manifestFor(t, live.vaultHash))

	require.ErrorIs(t, err, errorz.VaultAccountInProgress)
}

// staleCertificates hides the stored certificate from the first read by epoch.
// An acceptance reads the certificate row first in its consistent read and
// again in the unit that stores, so the unit sees the stored row.
type staleCertificates struct {
	*postgres.CertificateRepo

	served bool
}

func (s *staleCertificates) GetByAccountIDAndKeyEpoch(
	ctx context.Context, accountID ids.AccountID, keyEpoch int64,
) (*account.Certificate, bool, error) {
	if !s.served {
		s.served = true

		return nil, false, nil
	}

	return s.CertificateRepo.GetByAccountIDAndKeyEpoch(ctx, accountID, keyEpoch)
}

// staleAcceptances hides the stored acceptance from the first plain read, as
// staleCertificates hides the certificate: both rows are stored in one unit,
// so a view taken before that unit committed misses both. The locked read of
// the storing unit is not hidden.
type staleAcceptances struct {
	*postgres.AcceptanceRepo

	served bool
}

func (s *staleAcceptances) Get(ctx context.Context, accountID ids.AccountID) (*account.Acceptance, bool, error) {
	if !s.served {
		s.served = true

		return nil, false, nil
	}

	return s.AcceptanceRepo.Get(ctx, accountID)
}

func (l *liveCeremonies) ceremoniesOverCertificates(
	certificates accountservice.Certificates,
	acceptances accountservice.Acceptances,
) *accountservice.Ceremonies {
	return l.ceremoniesWith(func(params *accountservice.CeremoniesParams) {
		params.Certificates = certificates
		params.Acceptances = acceptances
	})
}

// staleCeremonies is an acceptance that read before another one stored the
// certificate of the epoch and its acceptance row.
func (l *liveCeremonies) staleCeremonies() *accountservice.Ceremonies {
	return l.ceremoniesOverCertificates(
		&staleCertificates{CertificateRepo: postgres.NewCertificateRepo(l.handle)},
		&staleAcceptances{AcceptanceRepo: postgres.NewAcceptanceRepo(l.handle)},
	)
}

// A different certificate for an epoch whose certificate another acceptance
// stored after this one read none is refused with the conflict code: the
// storing unit judges the certificate row it reads under the locks, and the
// mark rule is not reached.
func TestACertificateLosingItsInsertToAnotherIsRefusedAsAConflict(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	_, err := live.ceremonies.Accept(t.Context(), live.certification(seeded, []byte("the first certificate")))
	require.NoError(t, err)

	before := live.storedRows(t, seeded)
	events := live.auditEvents(t)

	_, err = live.staleCeremonies().Accept(t.Context(), live.certification(seeded, []byte("another certificate")))

	require.ErrorIs(t, err, errorz.AccountCertificateConflict)
	require.ErrorIs(t, err, account.ErrCertificateConflict)
	require.Equal(t, before, live.storedRows(t, seeded), "a refused certificate changed the stored rows")
	require.Equal(t, events, live.auditEvents(t))
}

// The same certificate accepted again after another acceptance stored it
// converges on the stored row: the acceptance signed outside the unit is
// returned to no one, and nothing is written.
func TestACertificateLosingItsInsertToItselfConverges(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	certification := live.certification(seeded, []byte("the certificate"))

	stored, err := live.ceremonies.Accept(t.Context(), certification)
	require.NoError(t, err)

	before := live.storedRows(t, seeded)
	events := live.auditEvents(t)
	signatures := live.identity.acceptanceSignatures.Load()

	again, err := live.staleCeremonies().Accept(t.Context(), certification)

	require.NoError(t, err)
	require.Equal(t, stored.AcceptanceBytes, again.AcceptanceBytes)
	require.Equal(t, stored.AcceptanceHash, again.AcceptanceHash)
	require.Equal(t, signatures+1, live.identity.acceptanceSignatures.Load(),
		"the acceptance that read a stale view was not signed once")
	require.Equal(t, before, live.storedRows(t, seeded), "a converging acceptance wrote a row")
	require.Equal(t, events, live.auditEvents(t), "a converging acceptance recorded an event")
}

// An acceptance row whose certificate row a view misses is a fault of the
// node's own storage: the mark rule answers resend, which no writer leaves
// behind, so nothing is signed, written or recorded.
func TestAnAcceptanceRowWithoutItsCertificateRowIsAFault(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	certification := live.certification(seeded, []byte("the certificate"))

	_, err := live.ceremonies.Accept(t.Context(), certification)
	require.NoError(t, err)

	before := live.storedRows(t, seeded)
	events := live.auditEvents(t)
	signatures := live.identity.acceptanceSignatures.Load()

	missing := live.ceremoniesOverCertificates(
		&staleCertificates{CertificateRepo: postgres.NewCertificateRepo(live.handle)},
		postgres.NewAcceptanceRepo(live.handle),
	)

	_, err = missing.Accept(t.Context(), certification)

	require.ErrorIs(t, err, errorz.StorageFailure)
	require.Equal(t, signatures, live.identity.acceptanceSignatures.Load(), "a fault signed an acceptance")
	require.Equal(t, before, live.storedRows(t, seeded))
	require.Equal(t, events, live.auditEvents(t))
}

// Key material already stored for an epoch is never replaced: an outcome that
// brings other sealed bytes is refused with the material conflict code.
func TestKeyMaterialLosingItsInsertToOtherBytesIsRefusedAsAConflict(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	live.seedMaterial(t, seeded)
	attemptID := live.seedAttempt(t, seeded, account.AttemptKindDKG, account.AttemptStateRunning)

	other := live.material(seeded, account.MaterialStatePending)
	other.SealedBytes = []byte("another sealed share")
	other.SealedHash = artifact.Hash(other.SealedBytes)

	_, err := live.ceremonies.Succeed(t.Context(), accountservice.Outcome{
		AttemptID: attemptID, Response: artifact.Response{
			Canonical: []byte("attestation"), IdentitySignature: []byte("signature"), QuorumSignature: nil,
		},
		Material:   other,
		EpochState: account.EpochStateAttested,
		AuditEvent: audit.EventTypeDKGAttestationEmitted,
	})

	require.ErrorIs(t, err, errorz.AccountMaterialConflict)
}

// staleSiblings hides every sibling from the pre-insert read, as a sibling
// adopted by a concurrent unit after that read would be.
type staleSiblings struct {
	*postgres.CeremonyAttemptRepo
}

func (staleSiblings) SelectOthersForKind(
	context.Context, ids.AccountID, int64, account.AttemptKind, ids.AttemptID,
) ([]*account.Attempt, error) {
	return nil, nil
}

func (l *liveCeremonies) ceremoniesOverAttempts(attempts accountservice.Attempts) *accountservice.Ceremonies {
	return l.ceremoniesWith(func(params *accountservice.CeremoniesParams) { params.Attempts = attempts })
}

// A fresh identifier that passed the sibling read and then lost the one live
// slot of the epoch to a concurrent adoption is refused as a temporary
// blockage, the answer the Hub retries on, and adopts nothing.
func TestAFreshIdentifierLosingTheLiveSlotAtTheInsertIsRefusedAsStillLive(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	running := live.seedAttempt(t, seeded, account.AttemptKindDKG, account.AttemptStateRunning)
	fresh := ids.AttemptID(uuid.Must(uuid.NewV7()))

	stale := live.ceremoniesOverAttempts(
		staleSiblings{CeremonyAttemptRepo: postgres.NewCeremonyAttemptRepo(live.handle)},
	)

	_, err := stale.Adopt(t.Context(), live.adoption(seeded, fresh, account.AttemptKindDKG))

	require.ErrorIs(t, err, errorz.AccountAttemptNotRemintable)
	require.ErrorIs(t, err, account.ErrAttemptStillLive)
	require.ErrorIs(t, err, account.ErrAttemptNotRemintable)

	held, _, err := live.ceremonies.Attempt(t.Context(), running)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateRunning, held.State)
	adopted, _, err := live.ceremonies.Attempt(t.Context(), fresh)
	require.NoError(t, err)
	require.Nil(t, adopted, "the refused replacement was adopted")
}

// staleAttempts hides the stored attempt from every read made before the
// insert, as a row another unit stored after those reads would be.
type staleAttempts struct {
	*postgres.CeremonyAttemptRepo

	inserted bool
}

func (s *staleAttempts) GetByAttemptID(ctx context.Context, attemptID ids.AttemptID) (*account.Attempt, bool, error) {
	if !s.inserted {
		return nil, false, nil
	}

	return s.CeremonyAttemptRepo.GetByAttemptID(ctx, attemptID)
}

func (s *staleAttempts) Insert(ctx context.Context, value *account.Attempt) (bool, error) {
	s.inserted = true

	return s.CeremonyAttemptRepo.Insert(ctx, value)
}

// A ceremony attempt identifier reused for different input, after the reads
// that would have caught it saw nothing, is refused at the insert as a
// mismatch and a conflict, never as a storage failure.
func TestACeremonyAttemptReusedAtTheInsertIsRefusedAsAMismatch(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	id := ids.AttemptID(uuid.Must(uuid.NewV7()))
	adoption := live.adoption(seeded, id, account.AttemptKindDKG)

	_, err := live.ceremonies.Adopt(t.Context(), adoption)
	require.NoError(t, err)

	drifted := adoption
	drifted.RequestBytes = append(append([]byte(nil), adoption.RequestBytes...), 0x00)
	drifted.RequestHash = canonical.HashString(canonical.DomainAccountManifest, drifted.RequestBytes)

	stale := live.ceremoniesOverAttempts(
		&staleAttempts{CeremonyAttemptRepo: postgres.NewCeremonyAttemptRepo(live.handle)},
	)

	_, err = stale.Adopt(t.Context(), drifted)

	require.ErrorIs(t, err, errorz.AccountImmutableMismatch)
	require.ErrorIs(t, err, account.ErrAttemptConflict)
	require.NotErrorIs(t, err, errorz.StorageFailure)
}
