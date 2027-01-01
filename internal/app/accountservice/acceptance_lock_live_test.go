package accountservice_test

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// An acceptance stores under the vault row, then the account row, and writes
// the certificate row of its key epoch. The cases below pin that order
// against the ceremony units of the account, which take the account row and
// never the vault row, and pin that a repeat takes no lock at all.

// lockWait bounds how long a case waits for a unit to reach a lock.
const lockWait = 10 * time.Second

// holdRows locks the vault row and, when accountID is given, the account row
// in a transaction of the database owner, and returns its release.
func (l *liveCeremonies) holdRows(t *testing.T, vaultID ids.VaultID, accountID *ids.AccountID) func() {
	t.Helper()

	tx, err := l.database.Owner.Begin(t.Context())
	require.NoError(t, err)

	var held int

	err = tx.QueryRow(t.Context(),
		"SELECT 1 FROM vaults WHERE vault_id = $1 FOR UPDATE", vaultID.UUID()).Scan(&held)
	require.NoError(t, err)

	if accountID != nil {
		err = tx.QueryRow(t.Context(),
			"SELECT 1 FROM accounts WHERE account_id = $1 FOR UPDATE", accountID.UUID()).Scan(&held)
		require.NoError(t, err)
	}

	released := false
	release := func() {
		if released {
			return
		}

		released = true

		require.NoError(t, tx.Rollback(context.WithoutCancel(t.Context())))
	}
	t.Cleanup(release)

	return release
}

// A repeat of a stored certificate is answered from the consistent read: it
// does not wait on the vault row or the account row another unit holds, and
// it signs nothing.
func TestARepeatedAcceptanceTakesNoLock(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	certification := live.certification(seeded, []byte("the certificate"))

	stored, err := live.ceremonies.Accept(t.Context(), certification)
	require.NoError(t, err)

	signatures := live.identity.acceptanceSignatures.Load()
	release := live.holdRows(t, seeded.vaultID, &seeded.accountID)

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()

	again, err := live.ceremonies.Accept(ctx, certification)

	release()
	require.NoError(t, err, "the repeat waited on a lock")
	require.Equal(t, stored.Acceptance.Bytes, again.Acceptance.Bytes)
	require.Equal(t, signatures, live.identity.acceptanceSignatures.Load(), "the repeat signed again")
}

// A first acceptance waits on the vault row before it asks for the account
// row: while it waits, a ceremony unit of the same account takes the account
// row and commits, and the acceptance stores once the vault row is released.
func TestAnAcceptanceWaitsForTheVaultBeforeItsAccount(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	certification := live.certification(seeded, []byte("the certificate"))

	release := live.holdRows(t, seeded.vaultID, nil)

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	accepting := make(chan error, 1)

	go func() {
		_, err := live.ceremonies.Accept(ctx, certification)
		accepting <- err
	}()

	pgtest.AwaitRowLockWaiters(t, live.database, 1, lockWait, "the acceptance does not wait on the vault row")

	adoptCtx, adoptCancel := context.WithTimeout(t.Context(), lockWait)
	defer adoptCancel()

	_, err := live.ceremonies.Adopt(adoptCtx,
		live.adoption(seeded, ids.AttemptID(uuid.Must(uuid.NewV7())), account.AttemptKindDKG))
	require.NoError(t, err, "the adoption waited on the acceptance")

	release()
	require.NoError(t, <-accepting)

	rows := live.storedRows(t, seeded)
	require.Equal(t, 1, rows.certificates)
	require.NotNil(t, rows.certificate.Acceptance)
}

// steppedVaults runs at once the first vault row lock taken through it is
// held. at answers false when its context ended first, and the unit then
// ends.
type steppedVaults struct {
	accountservice.VaultLocker

	calls atomic.Int64
	at    func(ctx context.Context) bool
}

func (s *steppedVaults) GetLockByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, bool, error) {
	locked, found, err := s.VaultLocker.GetLockByVaultID(ctx, vaultID)
	if err == nil && s.calls.Add(1) == 1 && !s.at(ctx) {
		return nil, false, werr.Wrapf(ctx.Err(), "waiting at the vault row")
	}

	return locked, found, err
}

// steppedAccounts runs at once the first account row lock taken through it
// is held.
type steppedAccounts struct {
	accountservice.Accounts

	calls atomic.Int64
	at    func(ctx context.Context) bool
}

func (s *steppedAccounts) GetLockByAccountID(
	ctx context.Context, accountID ids.AccountID,
) (*account.Account, bool, error) {
	locked, found, err := s.Accounts.GetLockByAccountID(ctx, accountID)
	if err == nil && s.calls.Add(1) == 1 && !s.at(ctx) {
		return nil, false, werr.Wrapf(ctx.Err(), "waiting at the account row")
	}

	return locked, found, err
}

// awaiting waits for ready and reports whether it came before ctx ended.
func awaiting(ctx context.Context, ready <-chan struct{}) bool {
	select {
	case <-ready:
		return true
	case <-ctx.Done():
		return false
	}
}

// awaitRowLockWaiter waits until a backend of the database waits on a row
// lock, and reports whether one did before ctx ended.
func awaitRowLockWaiter(ctx context.Context, database *pgtest.Database) bool {
	for {
		var waiting bool

		err := database.Owner.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM pg_catalog.pg_locks AS l
			JOIN pg_catalog.pg_stat_activity AS a ON a.pid = l.pid
			WHERE NOT l.granted AND a.datname = $1 AND l.locktype IN ('transactionid', 'tuple'))`,
			database.Name).Scan(&waiting)
		if err == nil && waiting {
			return true
		}

		select {
		case <-time.After(10 * time.Millisecond):
		case <-ctx.Done():
			return false
		}
	}
}

// A first acceptance holds the vault row while the activation of another
// account of the vault and an adoption on this account hold their account
// rows; it then asks for this account's row, which the adoption holds until
// it sees the acceptance wait on it. Time after time every unit finishes:
// no unit of an account asks for the vault row after its account row, so no
// deadlock is reported.
func TestAnAcceptanceAndTheCeremonyUnitsOfItsAccountAllFinish(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)

	// The other account of the vault, active, so that it is not the
	// vault's one unfinished account and its activation repeats each round.
	other := live.seedAccount(t)
	live.seedMaterial(t, other)
	_, err := live.ceremonies.Accept(t.Context(), live.certification(other, []byte("the other certificate")))
	require.NoError(t, err)

	activation := accountservice.Activation{
		AccountID:       other.accountID,
		KeyEpoch:        0,
		CertificateHash: live.certification(other, []byte("the other certificate")).CertificateHash,
		PublicKey:       append([]byte{0x04}, bytes.Repeat([]byte{0x07}, 64)...),
		Address:         "0x00112233445566778899aabbccddeeff00112233",
	}
	require.NoError(t, live.ceremonies.Activate(t.Context(), activation))

	for round := range 50 {
		acceptAndCeremoniesRound(t, live, other.vaultID, activation, round)
	}
}

func acceptAndCeremoniesRound(
	t *testing.T,
	live *liveCeremonies,
	vaultID ids.VaultID,
	activation accountservice.Activation,
	round int,
) {
	t.Helper()

	seeded := live.seedAccountIn(t, vaultID)

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	vaultHeld := make(chan struct{})
	adoptionHeld := make(chan struct{})
	activationHeld := make(chan struct{})

	accepting := live.ceremoniesWith(func(params *accountservice.CeremoniesParams) {
		params.Vaults = &steppedVaults{
			VaultLocker: postgres.NewVaultRepo(live.handle),
			at: func(ctx context.Context) bool {
				close(vaultHeld)

				return awaiting(ctx, adoptionHeld) && awaiting(ctx, activationHeld)
			},
		}
	})
	adopting := live.ceremoniesWith(func(params *accountservice.CeremoniesParams) {
		params.Accounts = &steppedAccounts{
			Accounts: postgres.NewAccountRepo(live.handle),
			at: func(ctx context.Context) bool {
				close(adoptionHeld)

				return awaiting(ctx, vaultHeld) && awaitRowLockWaiter(ctx, live.database)
			},
		}
	})
	activating := live.ceremoniesWith(func(params *accountservice.CeremoniesParams) {
		params.Accounts = &steppedAccounts{
			Accounts: postgres.NewAccountRepo(live.handle),
			at: func(ctx context.Context) bool {
				close(activationHeld)

				return awaiting(ctx, vaultHeld)
			},
		}
	})

	results := make(chan error, 3)

	go func() {
		// A certificate hash names one account's certificate.
		certificate := fmt.Appendf(nil, "the certificate of round %d", round)
		_, err := accepting.Accept(ctx, live.certification(seeded, certificate))
		results <- werr.Wrapf(err, "the acceptance")
	}()
	go func() {
		_, err := adopting.Adopt(ctx,
			live.adoption(seeded, ids.AttemptID(uuid.Must(uuid.NewV7())), account.AttemptKindDKG))
		results <- werr.Wrapf(err, "the adoption")
	}()
	go func() {
		results <- werr.Wrapf(activating.Activate(ctx, activation), "the activation")
	}()

	for range 3 {
		err := <-results
		if err != nil {
			cancel()
		}

		require.NoError(t, err, "round %d: a unit did not finish", round)
	}

	// The vault takes one unfinished account at a time.
	_, err := live.database.Owner.Exec(t.Context(),
		"UPDATE accounts SET state = 'failed', failure_code = 'test_failure' WHERE account_id = $1",
		seeded.accountID.UUID())
	require.NoError(t, err)
}

// arrivingVaults lets a unit ask for the vault row only once every one of
// the expected units reached it, so that each of them read before any
// stored.
type arrivingVaults struct {
	accountservice.VaultLocker

	mu       sync.Mutex
	expected int
	arrived  chan struct{}
}

func newArrivingVaults(handle postgres.Handle, expected int) *arrivingVaults {
	return &arrivingVaults{
		VaultLocker: postgres.NewVaultRepo(handle),
		expected:    expected,
		arrived:     make(chan struct{}),
	}
}

func (a *arrivingVaults) GetLockByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, bool, error) {
	a.mu.Lock()
	a.expected--
	if a.expected == 0 {
		close(a.arrived)
	}
	a.mu.Unlock()

	if !awaiting(ctx, a.arrived) {
		return nil, false, werr.Wrapf(ctx.Err(), "waiting for the other acceptance")
	}

	return a.VaultLocker.GetLockByVaultID(ctx, vaultID)
}

type accepted struct {
	certificate *account.CertificateRow
	err         error
}

// acceptTogether runs one acceptance per certification at once, each having
// read and signed before any of them asks for the vault row.
func (l *liveCeremonies) acceptTogether(
	t *testing.T, certifications ...accountservice.Certification,
) []accepted {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	vaults := newArrivingVaults(l.handle, len(certifications))
	ceremonies := l.ceremoniesWith(func(params *accountservice.CeremoniesParams) { params.Vaults = vaults })

	results := make([]accepted, len(certifications))

	var group sync.WaitGroup

	for i, certification := range certifications {
		group.Go(func() {
			results[i].certificate, results[i].err = ceremonies.Accept(ctx, certification)
		})
	}

	group.Wait()

	return results
}

// Two acceptances of one first certificate at once both sign, and one
// stores: the other judges again under the locks, finds the stored row and
// answers its bytes. One certificate row with one acceptance, one event.
func TestTwoAcceptancesOfOneAccountStoreOne(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	certification := live.certification(seeded, []byte("the certificate"))

	results := live.acceptTogether(t, certification, certification)

	require.NoError(t, results[0].err)
	require.NoError(t, results[1].err)
	require.Equal(t, int64(2), live.identity.acceptanceSignatures.Load(),
		"the two acceptances did not both read before either stored")

	rows := live.storedRows(t, seeded)
	require.Equal(t, 1, rows.certificates)
	require.NotNil(t, rows.certificate.Acceptance)
	require.Equal(t, rows.certificate.Acceptance.Bytes, results[0].certificate.Acceptance.Bytes)
	require.Equal(t, rows.certificate.Acceptance.Bytes, results[1].certificate.Acceptance.Bytes)
	require.Equal(t, 1, live.acceptedEvents(t, rows.certificate.Acceptance.Hash))
}

// Two different first certificates of one account and epoch at once: the
// winner's certificate and acceptance are stored, the other is refused as a
// conflict, and what it signed is returned to no one.
func TestTwoDifferentFirstCertificatesStoreOne(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	first := live.certification(seeded, []byte("the first certificate"))
	second := live.certification(seeded, []byte("the second certificate"))

	results := live.acceptTogether(t, first, second)

	winner, loser := 0, 1
	if results[0].err != nil {
		winner, loser = 1, 0
	}

	require.NoError(t, results[winner].err)
	require.ErrorIs(t, results[loser].err, errorz.AccountCertificateConflict)
	require.ErrorIs(t, results[loser].err, account.ErrCertificateConflict)
	require.Nil(t, results[loser].certificate, "the refused acceptance was returned")
	require.Equal(t, int64(2), live.identity.acceptanceSignatures.Load())

	rows := live.storedRows(t, seeded)
	require.Equal(t, 1, rows.certificates)
	require.Equal(t, results[winner].certificate.CertificateHash, rows.certificate.CertificateHash)
	require.Equal(t, results[winner].certificate.CertificateHash, rows.certificate.CertificateHash)
	require.Equal(t, results[winner].certificate.Acceptance.Bytes, rows.certificate.Acceptance.Bytes)
	require.Equal(t, 1, live.acceptedEvents(t, rows.certificate.Acceptance.Hash))
}

// unitlessIdentity records whether the acceptance was signed inside a unit.
type unitlessIdentity struct {
	*liveIdentity

	inUnit atomic.Bool
}

func (u *unitlessIdentity) SignCertificateAcceptance(
	ctx context.Context,
	value domainsigner.CertificateAcceptanceCanonical,
) ([]byte, error) {
	if postgres.InTransaction(ctx) {
		u.inUnit.Store(true)
	}

	return u.liveIdentity.SignCertificateAcceptance(ctx, value)
}

// The custodian is called with no unit open: no lock is held across the
// signature.
func TestTheAcceptanceIsSignedOutsideTheUnit(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	identity := &unitlessIdentity{liveIdentity: live.identity}

	ceremonies := live.ceremoniesWith(func(params *accountservice.CeremoniesParams) { params.Identity = identity })

	_, err := ceremonies.Accept(t.Context(), live.certification(seeded, []byte("the certificate")))
	require.NoError(t, err)
	require.Equal(t, int64(1), live.identity.acceptanceSignatures.Load())
	require.False(t, identity.inUnit.Load(), "the acceptance was signed inside a unit")
}
