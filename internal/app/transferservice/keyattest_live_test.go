package transferservice_test

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/keyprofile"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
)

// A holder that keeps its seat answers a transfer manifest with its key
// attestation of origin carried: signed once from its own stored facts,
// stored with the try, and repeated from the try row. A share is compared by
// length and equality, never shown.

// keyCustody counts what the custodian is asked to open and sign.
type keyCustody struct {
	transferservice.Custody

	mu     sync.Mutex
	opened int
	signed int
}

func (c *keyCustody) OpenMaterial(
	ctx context.Context, binding domainsigner.MaterialBinding, sealed secret.Sealed,
) (*secret.Buf, error) {
	c.mu.Lock()
	c.opened++
	c.mu.Unlock()

	return c.Custody.OpenMaterial(ctx, binding, sealed)
}

func (c *keyCustody) SignKeyAttestation(
	ctx context.Context, value artifacts.KeyAttestation,
) (artifact.Signed, error) {
	c.mu.Lock()
	c.signed++
	c.mu.Unlock()

	return c.Custody.SignKeyAttestation(ctx, value)
}

// custodyCalls are how often the custodian opened a share and signed a key
// attestation.
type custodyCalls struct {
	opened, signed int
}

func (c *keyCustody) counts() custodyCalls {
	c.mu.Lock()
	defer c.mu.Unlock()

	return custodyCalls{opened: c.opened, signed: c.signed}
}

// keyWatched is the world's transfers with the node's custodian watched.
func (w world) keyWatched(t *testing.T) (*transferservice.Transfers, *keyCustody) {
	t.Helper()

	with := w.live.seams()
	custody := &keyCustody{Custody: with.custody, mu: sync.Mutex{}, opened: 0, signed: 0}
	with.custody = custody

	return w.live.transfersOf(t, with), custody
}

// seat is the node's seat in the world's vault.
func (w world) seat(t *testing.T) string {
	t.Helper()

	seat, seated := w.first.SeatOf(w.live.self.ID.UUID())
	require.True(t, seated)

	return seat
}

// keyAttestationOf is the key attestation outcome answers, verified under
// the node's identity key and the profile of the account's suite.
func (w world) keyAttestationOf(t *testing.T, outcome transfer.Outcome) *artifacts.KeyAttestation {
	t.Helper()

	require.Nil(t, outcome.Refusal, "the manifest was refused")
	require.NotNil(t, outcome.KeyAttestation, "the manifest was answered with no key attestation")

	decoded, err := artifacts.DecodeKeyAttestation(outcome.KeyAttestation.Canonical)
	require.NoError(t, err)

	decoded.IdentitySignature = outcome.KeyAttestation.IdentitySignature

	profile, known := keyprofile.For(w.account.Manifest.Protocol.Suite)
	require.True(t, known)
	require.NoError(t, decoded.Verify(w.live.self.Identity.IdentityPublicKey, profile),
		"the key attestation does not verify under the node's identity key")

	return decoded
}

// ownShare is the own public share of the node's share of the account.
func (w world) ownShare(t *testing.T) []byte {
	t.Helper()

	share, err := w.live.self.Backend.OwnPublicShare(t.Context(), w.account.Shares[w.live.self.ID])
	require.NoError(t, err)

	return share
}

// recordedShareOf is the own public share the base certificate records for
// seat.
func recordedShareOf(t *testing.T, base *artifacts.AccountCertificate, seat string) []byte {
	t.Helper()

	for _, attestation := range base.KeyAttestations {
		if attestation.Seat == seat {
			return attestation.OwnPublicShare
		}
	}

	require.Fail(t, "the base records no share for the seat")

	return nil
}

// countOf is the single count query returns on the node's database.
func (nd *node) countOf(t *testing.T, query string, args ...any) int {
	t.Helper()

	var counted int
	require.NoError(t, nd.database.Owner.QueryRow(t.Context(), query, args...).Scan(&counted))

	return counted
}

func (nd *node) keyAttestedEvents(t *testing.T) int {
	t.Helper()

	return nd.countOf(t, "SELECT count(*) FROM audit_events WHERE event_type = $1",
		string(audit.EventTypeTransferKeyAttested))
}

func (nd *node) cachedShares(t *testing.T) int {
	t.Helper()

	return nd.countOf(t, "SELECT count(*) FROM own_public_shares")
}

func (nd *node) cachedShare(t *testing.T, accountID ids.AccountID, keyEpoch int64) []byte {
	t.Helper()

	share, found, err := postgres.NewOwnShareRepo(postgres.NewHandle(nd.database.Owner)).Get(
		t.Context(), accountID, keyEpoch)
	require.NoError(t, err)
	require.True(t, found, "no own public share is cached")

	return share
}

// A kept holder answers its manifest with a carried key attestation, signed
// under its identity key, naming the try as the node stored it, the base's
// key, address and hash, its own seat and the own public share the base
// records for it. The try row holds the same bytes, and the chain one event
// filed under the account in the vault.
func TestAKeptHolderAnswersItsManifestWithACarriedKeyAttestation(t *testing.T) {
	t.Parallel()

	made := keptHolderWorld(t)
	manifest := made.manifest(1)
	admission := manifestDoor(manifest, 0)

	outcome := admitManifest(t, made.live.transfers(t), admission)
	attestation := made.keyAttestationOf(t, outcome)

	base := made.account.Certificate
	seat := made.seat(t)

	require.Equal(t, artifacts.KeyOriginCarried, attestation.Origin)
	require.Equal(t, made.account.ID.UUID(), attestation.AccountID)
	require.Equal(t, manifest.Hash(), attestation.AccountManifestHash)
	require.Equal(t, uint64(1), attestation.KeyEpoch)
	require.Equal(t, admission.AttemptID.UUID(), attestation.AttemptID)
	require.Equal(t, base.PublicKey, attestation.PublicKey)
	require.Equal(t, base.Address, attestation.Address)
	require.Equal(t, base.Hash(), attestation.BaseCertificateHash)
	require.Equal(t, made.live.self.ID.UUID(), attestation.SignerID)
	require.Equal(t, seat, attestation.Seat)
	require.True(t, bytes.Equal(recordedShareOf(t, base, seat), attestation.OwnPublicShare),
		"the attestation names another share than the base records for the seat")

	stored, found := made.live.try(t, made.account.ID, 1)
	require.True(t, found)
	require.Equal(t, outcome.KeyAttestation, stored.KeyAttestation, "the answer is not the stored attestation")

	require.Equal(t, 1, made.live.keyAttestedEvents(t))
	require.Equal(t, 1, made.live.countOf(t,
		"SELECT count(*) FROM audit_events WHERE event_type = $1 AND vault_id = $2 AND account_id = $3",
		string(audit.EventTypeTransferKeyAttested), made.vaultID().UUID(), made.account.ID.UUID()))
}

// A repeat of the manifest is answered with the stored bytes: nothing is
// signed again and nothing is appended.
func TestARepeatedManifestIsAnsweredWithTheStoredKeyAttestation(t *testing.T) {
	t.Parallel()

	made := keptHolderWorld(t)
	transfers, custody := made.keyWatched(t)
	admission := manifestDoor(made.manifest(1), 0)

	first := admitManifest(t, transfers, admission)
	require.NotNil(t, first.KeyAttestation)

	again := admitManifest(t, transfers, admission)
	require.Equal(t, first, again, "a repeat is not answered byte for byte")

	require.Equal(t, 1, custody.counts().signed, "a repeat was signed again")
	require.Equal(t, 1, made.live.keyAttestedEvents(t))
}

// What a key attestation names is the try as the node stored it: the frame
// gives the service the account, the attempt, the manifest and the base
// epoch, nothing else. A fresh attempt replaces the try and is attested
// anew for that attempt; the fact on the chain is the same, so the chain
// holds one event, and so it does after a try at another key epoch. A try
// of another target version is another fact.
func TestAKeyAttestationNamesTheTryAsTheNodeRecordedIt(t *testing.T) {
	t.Parallel()

	made := keptHolderWorld(t)
	transfers := made.live.transfers(t)

	first := manifestDoor(made.manifest(1), 0)
	firstAttestation := made.keyAttestationOf(t, admitManifest(t, transfers, first))

	fresh := first
	fresh.AttemptID = ids.AttemptID(uuid.Must(uuid.NewV7()))
	freshOutcome := admitManifest(t, transfers, fresh)
	freshAttestation := made.keyAttestationOf(t, freshOutcome)

	require.Equal(t, fresh.AttemptID.UUID(), freshAttestation.AttemptID)
	require.Equal(t, first.AttemptID.UUID(), firstAttestation.AttemptID)
	require.True(t, bytes.Equal(firstAttestation.OwnPublicShare, freshAttestation.OwnPublicShare),
		"a fresh attempt names another own public share")
	require.Equal(t, firstAttestation.AccountManifestHash, freshAttestation.AccountManifestHash)

	stored, found := made.live.try(t, made.account.ID, 1)
	require.True(t, found)
	require.Equal(t, fresh.AttemptID, stored.AttemptID)
	require.Equal(t, freshOutcome.KeyAttestation, stored.KeyAttestation)

	require.Equal(t, 1, made.live.keyAttestedEvents(t), "the same fact was recorded twice")

	made.keyAttestationOf(t, admitManifest(t, transfers, manifestDoor(made.manifest(2), 0)))
	require.Equal(t, 1, made.live.keyAttestedEvents(t), "another key epoch recorded the same fact again")

	next := backuptest.Successor(t, made.target.Manifest,
		[]backuptest.Party{made.live.self, made.holders[2]}, made.live.all[4], made.live.all[3].ID)
	backuptest.StoreFinalSuccessor(t, made.live.database, made.live.self, next)

	later := transferManifest(made.account.Manifest, next.Manifest, 3)
	made.keyAttestationOf(t, admitManifest(t, transfers, manifestDoor(later, 0)))
	require.Equal(t, 2, made.live.keyAttestedEvents(t), "another target version is no fact of its own")
}

// A base that records the node's own public share for its seat in the
// node's own statement gives the share: nothing is opened, and the cache
// holds the recorded value.
func TestAKeptHolderTakesTheShareItsOwnRecordNamesWithoutOpeningIt(t *testing.T) {
	t.Parallel()

	made := keptHolderWorld(t)
	transfers, custody := made.keyWatched(t)

	made.keyAttestationOf(t, admitManifest(t, transfers, manifestDoor(made.manifest(1), 0)))

	require.Zero(t, custody.counts().opened, "a share was opened for a base that records it")
	require.True(t, bytes.Equal(recordedShareOf(t, made.account.Certificate, made.seat(t)),
		made.live.cachedShare(t, made.account.ID, 0)), "the cache holds another share than the base records")
}

// A record of the node's seat that names another signer or another
// identity key is not the node's own statement: the node opens its share
// once and caches what it read, never the recorded value.
func TestARecordOfTheNodesSeatThatIsNotItsOwnIsNotTrusted(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(record *artifacts.KeyAttestation, other identity.PublicKey){
		"another signer id": func(record *artifacts.KeyAttestation, _ identity.PublicKey) {
			record.SignerID = uuid.Must(uuid.NewV7())
		},
		"another identity key": func(record *artifacts.KeyAttestation, other identity.PublicKey) {
			record.IdentityPublicKey = other
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			made := keptHolderWorld(t)
			seat := made.seat(t)
			// A value the node would name only if it trusted the record.
			recorded := append([]byte{2}, bytes.Repeat([]byte{7}, 32)...)

			made.rebase(t, func(base *artifacts.AccountCertificate) {
				for _, record := range base.KeyAttestations {
					if record.Seat == seat {
						change(record, made.holders[2].Identity.IdentityPublicKey)
						record.OwnPublicShare = bytes.Clone(recorded)
					}
				}
			})

			transfers, custody := made.keyWatched(t)
			attestation := made.keyAttestationOf(t,
				admitManifest(t, transfers, manifestDoor(made.manifest(1), 0)))

			share := made.ownShare(t)

			require.Equal(t, 1, custody.counts().opened, "the share was not opened exactly once")
			require.False(
				t,
				bytes.Equal(recorded, attestation.OwnPublicShare),
				"a record of another holder was trusted",
			)
			require.True(t, bytes.Equal(share, attestation.OwnPublicShare),
				"the attestation names another share than the node holds")
			require.True(t, bytes.Equal(share, made.live.cachedShare(t, made.account.ID, 0)),
				"the cache holds another share than the node holds")
		})
	}
}

// A base that records no own public share for the node's seat: the node
// opens its share once, reads the public part and caches it; a second try of
// the same key epoch under a fresh attempt reads the cache and opens
// nothing.
func TestAKeptHolderWhoseBaseRecordsNoShareReadsItOnce(t *testing.T) {
	t.Parallel()

	made := keptHolderWorld(t)
	made.recordNoShare(t)
	transfers, custody := made.keyWatched(t)

	first := made.keyAttestationOf(t, admitManifest(t, transfers, manifestDoor(made.manifest(1), 0)))

	require.Equal(t, 1, custody.counts().opened, "the share was not opened exactly once")
	require.Equal(t, 1, made.live.cachedShares(t))

	share := made.ownShare(t)
	require.True(t, bytes.Equal(share, first.OwnPublicShare), "the attestation names another share than the node holds")
	require.True(t, bytes.Equal(share, made.live.cachedShare(t, made.account.ID, 0)),
		"the cache holds another share than the node holds")

	second := made.keyAttestationOf(t, admitManifest(t, transfers, manifestDoor(made.manifest(1), 0)))

	require.Equal(t, custodyCalls{opened: 1, signed: 2}, custody.counts(), "a later try opened the share again")
	require.True(t, bytes.Equal(first.OwnPublicShare, second.OwnPublicShare), "the second try names another share")
}

// recordNoShare rewrites the stored base so that the record of the node's
// seat carries no own public share.
func (w world) recordNoShare(t *testing.T) {
	t.Helper()

	seat := w.seat(t)

	w.rebase(t, func(base *artifacts.AccountCertificate) {
		for _, record := range base.KeyAttestations {
			if record.Seat == seat {
				record.OwnPublicShare = nil
			}
		}
	})
}

// steppedVaults runs at on the call-th vault row lock taken through it,
// after the lock is held when held is set and before it is asked for
// otherwise. at answers false when its context ended first, and the unit
// then ends.
type steppedVaults struct {
	transferservice.VaultLocker

	mu    sync.Mutex
	calls int
	call  int
	held  bool
	at    func(ctx context.Context) bool
	// waited is set by at when it saw another unit wait on a lock.
	waited bool
}

func (s *steppedVaults) GetLockByVaultID(ctx context.Context, vaultID ids.VaultID) (*vault.Vault, bool, error) {
	s.mu.Lock()
	s.calls++
	step := s.calls == s.call
	s.mu.Unlock()

	if step && !s.held && !s.at(ctx) {
		return nil, false, werr.Wrapf(ctx.Err(), "waiting for the abort")
	}

	locked, found, err := s.VaultLocker.GetLockByVaultID(ctx, vaultID)

	if step && s.held && err == nil && !s.at(ctx) {
		return nil, false, werr.Wrapf(ctx.Err(), "waiting for the abort")
	}

	return locked, found, err
}

// The own public share is cached as soon as it is read, before the try's
// storing unit: a try aborted between the opening of the share and that
// unit leaves the value cached, and the next try of the account and epoch
// opens nothing.
func TestAnAbortedTryLeavesTheShareItOpenedCached(t *testing.T) {
	t.Parallel()

	made := keptHolderWorld(t)
	made.recordNoShare(t)
	plain, custody := made.keyWatched(t)

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	first := manifestDoor(made.manifest(1), 0)
	manifest, err := artifacts.DecodeAccountManifest(first.Manifest)
	require.NoError(t, err)

	with := made.live.seams()
	with.custody = custody
	// The second vault lock is the key attestation's storing unit: the
	// abort runs to its end before the unit asks for it.
	stepped := &steppedVaults{VaultLocker: with.vaults, call: 2, held: false}
	stepped.at = func(context.Context) bool {
		// The test's own context: the abort is a unit of its own, and the
		// hook runs inside the storing unit's.
		return plain.Abort(ctx, pairing.CeremonyAbort{
			AttemptID: first.AttemptID, AccountID: made.account.ID, AccountManifestHash: manifest.Hash(),
		}) == nil
	}
	with.vaults = stepped

	outcome, err := made.live.transfersOf(t, with).AdmitManifest(ctx, first)
	require.NoError(t, err)
	requireRefused(t, outcome, transfer.ReasonTryGone)

	require.Equal(t, 1, custody.counts().opened)
	require.Zero(t, made.live.keyAttestedEvents(t), "a try aborted before its unit was recorded")
	require.Equal(t, 1, made.live.cachedShares(t), "the share read for the aborted try was not cached")

	made.keyAttestationOf(t, admitManifest(t, plain, manifestDoor(made.manifest(1), 0)))
	require.Equal(t, 1, custody.counts().opened, "the next try opened the share again")
}

// The key attestation's unit takes the vault row and then the try row, as
// the abort of the same try does. Held after its vault lock until the abort
// is seen waiting on it, both finish and the abort deletes the attested
// try; held before its vault lock until the abort finished, the unit finds
// the try gone and answers try_gone. Neither order deadlocks.
func TestAKeyAttestationAndATryAbortBothFinish(t *testing.T) {
	t.Parallel()

	for name, step := range map[string]unitStep{
		"held after the vault lock": stepAfterVaultLock, "held before it": stepBeforeVaultLock,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			steppedAbort(t, step)
		})
	}
}

// unitStep is where the key attestation's unit is held while the abort of
// its try runs.
type unitStep int

const (
	stepAfterVaultLock unitStep = iota
	stepBeforeVaultLock
)

// steppedAbort is one order of the key attestation's unit and the abort of
// its try, the unit held at step.
func steppedAbort(t *testing.T, step unitStep) {
	t.Helper()

	held := step == stepAfterVaultLock

	made := keptHolderWorld(t)
	admission := manifestDoor(made.manifest(1), 0)

	// Admitted first, so that the manifest's own storing unit is a repeat
	// and the key attestation's unit takes the second vault lock.
	_, err := transferservice.Admit(t.Context(), made.live.transfers(t), admission)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	manifest, err := artifacts.DecodeAccountManifest(admission.Manifest)
	require.NoError(t, err)

	aborts := made.live.transfers(t)
	aborting := make(chan error, 1)
	abort := func() {
		aborting <- aborts.Abort(ctx, pairing.CeremonyAbort{
			AttemptID: admission.AttemptID, AccountID: made.account.ID, AccountManifestHash: manifest.Hash(),
		})
	}

	with := made.live.seams()
	stepped := &steppedVaults{VaultLocker: with.vaults, call: 2, held: held}
	stepped.at = func(ctx context.Context) bool {
		go abort()

		if held {
			// Go on only once the abort waits on the vault row this unit
			// holds.
			stepped.waited = made.live.awaitLockWait(ctx)

			return stepped.waited
		}

		select {
		case err := <-aborting:
			aborting <- err

			return true
		case <-ctx.Done():
			return false
		}
	}
	with.vaults = stepped

	outcome, err := made.live.transfersOf(t, with).AdmitManifest(ctx, admission)
	require.NoError(t, err)
	require.NoError(t, <-aborting)

	if held {
		require.NotNil(t, outcome.KeyAttestation, "the unit that held the vault row did not attest")
		require.True(t, stepped.waited, "the abort never waited on the vault row")
	} else {
		requireRefused(t, outcome, transfer.ReasonTryGone)
	}

	_, found := made.live.try(t, made.account.ID, 1)
	require.False(t, found, "the abort left the try")
}

// awaitLockWait waits until a backend of the node's database waits on a
// lock, and reports whether one did before ctx ended. pg_locks shows every
// backend's waits to every role, which pg_stat_activity's wait columns do
// not; its database name does.
func (nd *node) awaitLockWait(ctx context.Context) bool {
	for {
		var waiting bool

		err := nd.database.Owner.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM pg_locks AS l JOIN pg_stat_activity AS a ON a.pid = l.pid
			WHERE NOT l.granted AND a.datname = current_database())`).Scan(&waiting)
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
