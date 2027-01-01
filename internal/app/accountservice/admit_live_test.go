package accountservice_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	coreidentity "github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/auditservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/factories/fakevault"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// The two admission gates the fakes cannot demonstrate. The ceiling and the
// one-key-generation-per-vault rule are both read-then-insert, and whether the
// pair is a SERIALIZATION is a property of the database rather than of this
// service: a harness with a fake transaction manager runs two admissions one
// after another and passes with the lock removed, which is exactly the defect
// these exist to catch. Both tests below run two admissions at once against a
// real database.

// admitLive is the admission service over real repositories.
type admitLive struct {
	service  *accountservice.Lifecycle
	handle   postgres.Handle
	manager  *postgres.Manager
	identity *liveIdentity
	barrier  *meetingAccounts
	// vaultHash is the accepted vault manifestFor names by default.
	vaultHash string
}

// meetingAccounts widens the windows the races need, and it is a pair of
// BARRIERS rather than a sleep so the test says what it is waiting for.
//
// Two arrival points, because the two races open at different moments and a
// single sticky gate would close the second one the moment the first filled
// it:
//
//   - GetByAccountID is the CONVERGENCE window. Admit reads it once outside
//     any transaction as a fast path, and two announcements of one manifest
//     both find nothing there; the loser then reaches the admission
//     transaction after the winner committed. A barrier reached only inside
//     the transaction would be reached after that commit and would prove
//     nothing.
//   - CountNonterminal is the CEILING window. Two admissions whose settings read took no
//     row lock both reach it and go on to insert from the same stale view,
//     which is the defect. With the lock only one can be there at a time, so
//     that barrier falls back to its own deadline and the test costs the
//     deadline instead of hanging.
//
// Both are armed per race rather than at construction: the admissions a test
// makes while setting itself up are not part of the race, and a barrier they
// had already filled would release the racers immediately.
// raceGates is the pair of arrival points one race is armed with.
type raceGates struct {
	lookups chan struct{}
	counts  chan struct{}
}

type meetingAccounts struct {
	accountservice.AccountRepository

	deadline time.Duration

	mu      sync.Mutex
	lookups chan struct{}
	counts  chan struct{}
}

// errSeedRows is the leaf of a seeding step that did not touch exactly one row.
var errSeedRows = errors.New("seeding the accepted vault touched an unexpected number of rows")

var errNotMovedIn = errors.New("the row of the account being moved in was not inserted")

func (m *meetingAccounts) CountNonterminal(ctx context.Context) (int64, error) {
	meet(m.gates().counts, m.deadline)

	return m.AccountRepository.CountNonterminal(ctx)
}

func (m *meetingAccounts) GetByAccountID(
	ctx context.Context, accountID ids.AccountID,
) (*account.Account, bool, error) {
	meet(m.gates().lookups, m.deadline)

	return m.AccountRepository.GetByAccountID(ctx, accountID)
}

// arm makes the next parties admissions meet each other at both points.
func (m *meetingAccounts) arm(parties int) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.lookups = make(chan struct{}, parties)
	m.counts = make(chan struct{}, parties)
}

// gates reads both channels under the lock: arm replaces them between races,
// and a racer that read one before the swap and one after would meet nobody.
// One struct rather than two channels of the same type, which a caller could
// transpose in silence.
func (m *meetingAccounts) gates() raceGates {
	m.mu.Lock()
	defer m.mu.Unlock()

	return raceGates{lookups: m.lookups, counts: m.counts}
}

// meet blocks until every party has arrived at one gate, or until the deadline
// says they never will. A gate is sticky once full, so the reads admitLocked
// and the read-back make afterwards pass straight through and no arrival point
// can deadlock another.
func meet(gate chan struct{}, deadline time.Duration) {
	if gate == nil {
		return
	}

	select {
	case gate <- struct{}{}:
	default:
	}

	timer := time.NewTimer(deadline)
	defer timer.Stop()

	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()

	for len(gate) < cap(gate) {
		select {
		case <-timer.C:
			return
		case <-ticker.C:
		}
	}
}

func newAdmitLive(t *testing.T, ceiling int) *admitLive {
	t.Helper()

	database := pgtest.Clone(t)
	handle := postgres.NewHandle(database.Pool(t, pgtest.Owner, 3))

	identity := seedLiveIdentity(t, handle)
	manager := postgres.NewManager(handle)
	settings := postgres.NewSettingsRepo(handle)

	barrier := &meetingAccounts{
		AccountRepository: postgres.NewAccountRepo(handle), deadline: time.Second,
	}

	name, err := domainsettings.ParseName("signer-01")
	require.NoError(t, err)
	require.NoError(t, settings.SetName(t.Context(), name, liveNow()))
	require.NoError(t, settings.SetMaxAccounts(t.Context(), ceiling, liveNow()))

	live := &admitLive{
		service: accountservice.NewLifecycle(accountservice.LifecycleParams{
			Manager:     manager,
			Accounts:    barrier,
			Vaults:      postgres.NewVaultVersionRepo(handle),
			Settings:    settings,
			Auditor:     auditservice.NewChain(postgres.NewAuditEventRepo(handle), identity),
			Descriptors: admitDescriptors(liveDescriptors()),
			Now:         liveNow,
		}),
		handle:   handle,
		manager:  manager,
		identity: identity,
		barrier:  barrier,
	}

	live.vaultHash = seedAcceptedVault(t, handle, manager, liveVaultManifest())

	return live
}

// liveVaultManifest is one structurally valid vault manifest. Its roster and
// rule exist so the row the admission reads back decodes; nothing in this file
// signs or verifies it.
func liveVaultManifest() artifacts.VaultManifest {
	first := uuid.MustParse("01993c3c-0000-7000-8000-0000000000a1")
	second := uuid.MustParse("01993c3c-0000-7000-8000-0000000000b1")
	received := liveNow().Add(-time.Hour)

	return artifacts.VaultManifest{
		Version: artifacts.VaultManifestVersion,
		VaultID: uuid.Must(uuid.NewV7()),
		Change:  artifacts.ChangeCreated,
		Participants: []artifacts.Participant{
			{
				SignerID:                 first,
				Seat:                     artifacts.NewSeat(first),
				IdentityKeyFingerprint:   liveFingerprint(0x11),
				EncryptionKeyFingerprint: liveFingerprint(0x21),
			},
			{
				SignerID:                 second,
				Seat:                     artifacts.NewSeat(second),
				IdentityKeyFingerprint:   liveFingerprint(0x12),
				EncryptionKeyFingerprint: liveFingerprint(0x22),
			},
		},
		AccessRule: accessrule.Rule{
			Required:  []uuid.UUID{first},
			Optional:  []uuid.UUID{second},
			Threshold: 1,
		},
		CreatedAtUnixMs: received.UnixMilli(),
		ExpiresAtUnixMs: received.Add(24 * time.Hour).UnixMilli(),
	}
}

// liveDescriptors is the one protocol every account manifest in this file
// names, so the suite gate is never what refuses.
func liveDescriptors() []mpc.Descriptor {
	return []mpc.Descriptor{{
		Suite:   protocol.SuiteCBMPCEcdsaMPACv1,
		Scheme:  protocol.SchemeECDSAMPC,
		Curve:   protocol.CurveSecp256k1,
		Backend: "cb-mpc-go",
		Version: "cb-mpc/v0.2.1+cb-mpc-go/v0.1.0-beta",
	}}
}

func liveFingerprint(seed byte) coreidentity.Fingerprint {
	return coreidentity.Fingerprint("sha256:" + strings.Repeat(fmt.Sprintf("%02x", seed), 32))
}

// seedAcceptedVault writes the one foundation every account below stands on.
// The accepted shape carries the manager's decision bundle, which the schema's
// lifecycle CHECK requires and which the admission gate reads as consent.
func seedAcceptedVault(
	t *testing.T, handle postgres.Handle, manager *postgres.Manager, manifest artifacts.VaultManifest,
) string {
	t.Helper()

	require.NoError(t, manifest.Validate())

	now := liveNow()
	decided := now.Add(time.Minute)
	acceptanceBytes := []byte("the manager's signed acceptance")
	vaults := postgres.NewVaultRepo(handle)
	vaultID := ids.VaultID(manifest.VaultID)

	err := manager.Do(t.Context(), func(ctx context.Context) error {
		_, insertErr := vaults.Insert(ctx, fakevault.New(vaultID, manifest, now, now.Add(time.Hour)))

		return insertErr
	})
	require.NoError(t, err)

	err = manager.Do(t.Context(), func(ctx context.Context) error {
		locked, _, lockErr := vaults.GetLockByVaultID(ctx, vaultID)
		if lockErr != nil {
			return lockErr
		}

		locked.State = vault.StateAccepted
		locked.DecidedAt = null.From(decided)
		locked.Acceptance = &vault.StoredAcceptance{
			ArtifactBytes: acceptanceBytes,
			ArtifactHash:  artifact.Hash(acceptanceBytes),
			DecidedAt:     decided,
		}
		locked.UpdatedAt = decided

		affected, updateErr := vaults.UpdateDecision(ctx, locked)
		if updateErr != nil {
			return updateErr
		}

		if affected != 1 {
			return werr.Wrapf(errSeedRows, "%d rows", affected)
		}

		return nil
	})
	require.NoError(t, err)

	return manifest.Hash()
}

// manifestFor is one admissible account manifest naming an accepted vault.
func (*admitLive) manifestFor(t *testing.T, vaultHash string) artifacts.AccountManifest {
	t.Helper()

	manifest := liveManifest(ids.AccountID(uuid.Must(uuid.NewV7())))
	manifest.VaultHash = vaultHash
	require.NoError(t, manifest.Validate())

	return manifest
}

// anotherVault seeds a second accepted vault, so a race can put its two
// admissions on vaults that cannot refuse each other.
func (l *admitLive) anotherVault(t *testing.T) string {
	t.Helper()

	return seedAcceptedVault(t, l.handle, l.manager, liveVaultManifest())
}

// seatedVault seeds an accepted vault whose first version is a created
// version, each participant on a seat of a fresh id.
func (l *admitLive) seatedVault(t *testing.T) string {
	t.Helper()

	manifest := liveVaultManifest()

	for i := range manifest.Participants {
		manifest.Participants[i].Seat = artifacts.NewSeat(uuid.Must(uuid.NewV7()))
	}

	return seedAcceptedVault(t, l.handle, l.manager, manifest)
}

// The ceiling under a race. Two DIFFERENT manifests arrive at once with one
// slot left: without the settings row lock both read a count below the ceiling
// and both insert, and the signer ends up holding more accounts than its
// manager allowed.
func TestTwoConcurrentAdmissionsFillTheLastSlotOnce(t *testing.T) {
	t.Parallel()

	live := newAdmitLive(t, 2)

	// One slot is taken before the race, so exactly one is left.
	_, err := live.service.Admit(t.Context(), live.manifestFor(t, live.vaultHash))
	require.NoError(t, err)

	// The racers name vaults of their own: the ceiling is the ONLY rule that
	// may refuse either of them, and the per-vault index cannot stand in for
	// it.
	left := live.manifestFor(t, live.anotherVault(t))
	right := live.manifestFor(t, live.anotherVault(t))

	outcomes := live.race(t, left, right)

	admitted, refused := 0, 0

	for _, outcome := range outcomes {
		switch {
		case outcome.err == nil:
			admitted++
		case errors.Is(outcome.err, errorz.SignerMaxAccountsReached):
			refused++
		default:
			require.Failf(t, "unexpected admission outcome", "%v", outcome.err)
		}
	}

	require.Equal(t, 1, admitted, "the last slot admitted %d accounts", admitted)
	require.Equal(t, 1, refused, "the loser was not told the ceiling refused it")
	require.Equal(t, int64(2), live.count(t), "the signer holds more accounts than its ceiling")
}

// The vault rule under a race. Two DIFFERENT manifests for ONE vault arrive at
// once with the ceiling wide open: exactly one may open a key generation.
func TestTwoConcurrentAdmissionsOpenOneKeyGenerationPerVault(t *testing.T) {
	t.Parallel()

	live := newAdmitLive(t, 1000)

	outcomes := live.race(t,
		live.manifestFor(t, live.vaultHash), live.manifestFor(t, live.vaultHash))

	admitted, refused := 0, 0

	for _, outcome := range outcomes {
		switch {
		case outcome.err == nil:
			admitted++
		case errors.Is(outcome.err, errorz.VaultAccountInProgress):
			refused++
		default:
			require.Failf(t, "unexpected admission outcome", "%v", outcome.err)
		}
	}

	require.Equal(t, 1, admitted, "one vault opened %d key generations at once", admitted)
	require.Equal(t, 1, refused, "the loser was not told the vault was busy")
	require.Equal(t, int64(1), live.count(t))
}

// admission is one racer's answer: the account it was given, or the refusal.
type admission struct {
	value *account.Account
	err   error
}

// race runs the admissions concurrently and returns every outcome.
func (l *admitLive) race(t *testing.T, manifests ...artifacts.AccountManifest) []admission {
	t.Helper()

	l.barrier.arm(len(manifests))

	outcomes := make(chan admission, len(manifests))
	start := make(chan struct{})

	for _, manifest := range manifests {
		go func() {
			<-start

			value, err := l.service.Admit(context.WithoutCancel(t.Context()), manifest)
			outcomes <- admission{value: value, err: err}
		}()
	}

	close(start)

	results := make([]admission, 0, len(manifests))
	for range manifests {
		results = append(results, <-outcomes)
	}

	return results
}

// auditEvents counts the chain, for the tests that assert a converged
// admission grew it once and not twice.
func (l *admitLive) auditEvents(t *testing.T) int64 {
	t.Helper()

	count, err := postgres.NewAuditEventRepo(l.handle).Count(t.Context())
	require.NoError(t, err)

	return count
}

func (l *admitLive) count(t *testing.T) int64 {
	t.Helper()

	count, err := postgres.NewAccountRepo(l.handle).Count(t.Context())
	require.NoError(t, err)

	return count
}

// Failed accounts remain in history but release their live-account slot.
// At the ceiling, closing account A permits account B for the same vault.
func TestClosedAccountReleasesItsCeilingSlotForASuccessor(t *testing.T) {
	t.Parallel()

	live := newAdmitLive(t, 1)
	predecessor := live.manifestFor(t, live.vaultHash)
	successor := live.manifestFor(t, live.vaultHash)

	_, err := live.service.Admit(t.Context(), predecessor)
	require.NoError(t, err)

	_, err = live.service.Admit(t.Context(), successor)
	require.ErrorIs(t, err, errorz.SignerMaxAccountsReached,
		"a second live account crossed max_accounts")

	closer := accountservice.NewLifecycle(accountservice.LifecycleParams{
		Manager: live.manager, Accounts: postgres.NewAccountRepo(live.handle),
		Materials: postgres.NewKeyShareRepo(live.handle), Epochs: postgres.NewEpochRepo(live.handle),
		Auditor: auditservice.NewChain(postgres.NewAuditEventRepo(live.handle), live.identity),
		Now:     liveNow,
	})
	closed, err := closer.Close(t.Context(), ids.AccountID(predecessor.AccountID), predecessor.Hash())
	require.NoError(t, err)
	require.Equal(t, accountservice.ClosureRetired, closed.Outcome)

	admitted, err := live.service.Admit(t.Context(), successor)
	require.NoError(t, err)
	require.Equal(t, ids.AccountID(successor.AccountID), admitted.AccountID)
	require.Equal(t, account.StateProvisioning, admitted.State)
	require.Equal(t, int64(2), live.count(t), "the failed predecessor was not retained in listing totals")
}

// Key generation and a change of access that makes this node a holder count
// the same rows under one limit: with a limit of two accounts, one active and
// one being moved in, a key generation is refused at the limit.
func TestKeyGenerationAndMovesShareOneLimit(t *testing.T) {
	t.Parallel()

	live := newAdmitLive(t, 2)

	generated, err := live.service.Admit(t.Context(), live.manifestFor(t, live.vaultHash))
	require.NoError(t, err)
	live.activate(t, generated)

	moved := liveVaultManifest()
	movedHash := seedAcceptedVault(t, live.handle, live.manager, moved)
	live.moveIn(t, ids.VaultID(moved.VaultID), movedHash)

	_, err = live.service.Admit(t.Context(), live.manifestFor(t, live.vaultHash))
	require.ErrorIs(t, err, errorz.SignerMaxAccountsReached,
		"an active account and one being moved in left room for a key generation")
}

// activate moves an admitted account to active at its key epoch, with the
// certificate row an active account references; the row carries no key.
func (l *admitLive) activate(t *testing.T, admitted *account.Account) {
	t.Helper()

	hash := artifact.Hash([]byte(admitted.AccountID.String()))

	require.NoError(t, l.manager.Do(t.Context(), func(ctx context.Context) error {
		client := l.handle.TxClient(ctx)

		_, execErr := client.Exec(ctx, `INSERT INTO account_certificates (account_id, key_epoch, vault_id,
			vault_hash, certificate_hash, acceptance_bytes, acceptance_hash, accepted_at)
			VALUES ($1, $2, $3, $4, $5, '\x01'::bytea, $5, $6)`,
			admitted.AccountID.UUID(), admitted.KeyEpoch, admitted.VaultID.UUID(), admitted.Manifest.VaultHash,
			hash, liveNow())
		if execErr != nil {
			return execErr
		}

		_, execErr = client.Exec(ctx, `UPDATE account_epochs SET state = 'active' WHERE account_id = $1`,
			admitted.AccountID.UUID())
		if execErr != nil {
			return execErr
		}

		_, execErr = client.Exec(ctx, `UPDATE accounts SET state = 'active', public_key = '\x02'::bytea,
			address = 'stand-in', active_certificate_hash = $2 WHERE account_id = $1`,
			admitted.AccountID.UUID(), hash)

		return execErr
	}))
}

// moveIn stores the row of an account this node is being moved into, as the
// admission of a change of access stores it: provisioning at key epoch one,
// with the base's key and address, and its epoch preparing.
func (l *admitLive) moveIn(t *testing.T, vaultID ids.VaultID, vaultHash string) {
	t.Helper()

	manifest := l.manifestFor(t, vaultHash)
	manifest.KeyEpoch = 1

	moving, err := account.NewAccount(vaultID, manifest, liveNow())
	require.NoError(t, err)

	moving.PublicKey = []byte{0x02}
	moving.Address = null.From("stand-in")

	require.NoError(t, l.manager.Do(t.Context(), func(ctx context.Context) error {
		movedIn, insertErr := postgres.NewAccountRepo(l.handle).InsertMoving(ctx, moving)
		if insertErr != nil || !movedIn {
			return errors.Join(insertErr, errNotMovedIn)
		}

		_, insertErr = postgres.NewEpochRepo(l.handle).Insert(ctx, &account.Epoch{
			AccountID: moving.AccountID, KeyEpoch: 1, State: account.EpochStatePreparing,
			CreatedAt: liveNow(), UpdatedAt: liveNow(),
		})

		return insertErr
	}))
}

// Two announcements of ONE manifest, at once: both answer with the same
// account and neither is refused.
//
// This is the race the fast-path read outside the transaction cannot decide.
// Both racers make it, both find nothing, and the loser reaches the admission
// transaction after the winner committed — into a ceiling the winner just
// filled and a vault the winner's own account now occupies. Whichever gate ran
// first would refuse an account this signer holds and the caller asked about,
// which is neither Admit's stated idempotency nor what the repository answers
// a duplicate insert.
//
// The two ceilings drive the two gates separately: at 1 the ceiling is full
// the moment the winner inserts, at 1000 it is the vault that is occupied. The
// audit chain grows once either way — a convergence is not an admission.
func TestTwoConcurrentAnnouncementsOfOneManifestConvergeOnOneAccount(t *testing.T) {
	t.Parallel()

	for name, ceiling := range map[string]int{
		"the ceiling would refuse the loser":         1,
		"the vault occupancy would refuse the loser": 1000,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			live := newAdmitLive(t, ceiling)
			manifest := live.manifestFor(t, live.vaultHash)
			before := live.auditEvents(t)

			outcomes := live.race(t, manifest, manifest)

			for _, outcome := range outcomes {
				require.NoErrorf(t, outcome.err,
					"a repeat of one manifest was refused instead of converging")
				require.NotNil(t, outcome.value)
			}

			require.Equal(t, outcomes[0].value.AccountID, outcomes[1].value.AccountID,
				"one manifest produced two accounts")
			require.Equal(t, ids.AccountID(manifest.AccountID), outcomes[0].value.AccountID)
			require.Equal(t, account.StateProvisioning, outcomes[0].value.State)

			require.Equal(t, int64(1), live.count(t), "one manifest stored two accounts")
			require.Equal(t, before+1, live.auditEvents(t),
				"a converged announcement recorded a second admission")
		})
	}
}

// A key is generated only under the vault's current final version: once a
// later version is final, an account naming the first version is refused —
// in a vault this signer accepted, and in one it joined through the later
// version, whose first version it never took part in. The same first version
// takes an account while it is current.
func TestKeyGenerationUnderAnEarlierVersionIsRefused(t *testing.T) {
	t.Parallel()

	live := newAdmitLive(t, 1000)

	current := live.anotherVault(t)
	admitted, err := live.service.Admit(t.Context(), live.manifestFor(t, current))
	require.NoError(t, err, "an account naming the current first version was refused")
	require.Equal(t, account.StateProvisioning, admitted.State)

	live.laterVersion(t, live.vaultHash, vault.VersionStatusFinal, 0)

	for name, earlier := range map[string]string{
		"the first version of an accepted vault": live.vaultHash,
		"the first version of a joined vault":    live.joinedVault(t),
	} {
		_, err := live.service.Admit(t.Context(), live.manifestFor(t, earlier))
		require.ErrorIs(t, err, errorz.VaultStateInvalid, "an account naming %s was not refused", name)
		require.ErrorContains(t, err, "not this signer's current one")
	}

	require.Equal(t, int64(1), live.count(t), "a refused admission created an account")
}

// A key is generated under the node's current final version whatever its
// depth: a first version, and a later version over one, in a vault this
// signer accepted and in one it joined. The other guards hold as well: a
// version that is no longer current, a vault this signer was replaced in and
// a roster naming a removed participant are refused.
func TestKeyGenerationRunsUnderTheCurrentVersionAtAnyDepth(t *testing.T) {
	t.Parallel()

	live := newAdmitLive(t, 1000)

	seated := live.seatedVault(t)
	superseded := live.seatedVault(t)
	overSeated := live.laterVersion(t, superseded, vault.VersionStatusFinal, 0)
	require.Equal(t, artifacts.VaultManifestVersion, overSeated.Manifest.Version)

	joined := live.joinedVault(t)
	joinedRow, found, err := postgres.NewVaultRepo(live.handle).GetByVaultHash(t.Context(), joined)
	require.NoError(t, err)
	require.True(t, found)

	joinedCurrent, onChain, err := postgres.NewVaultVersionRepo(live.handle).
		CurrentFinal(t.Context(), joinedRow.VaultID)
	require.NoError(t, err)
	require.True(t, onChain)

	admitted := map[string]string{
		"a first version":                            seated,
		"a later version over a first version":       overSeated.VaultHash,
		"the version a joined vault was joined with": joinedCurrent.VaultHash,
	}

	for name, currentHash := range admitted {
		created, err := live.service.Admit(t.Context(), live.manifestFor(t, currentHash))
		require.NoError(t, err, "the current version took no account: %s", name)
		require.Equal(t, account.StateProvisioning, created.State, name)
	}

	require.Equal(t, int64(len(admitted)), live.count(t))

	replaced := live.seatedVault(t)
	replacedRow, found, err := postgres.NewVaultRepo(live.handle).GetByVaultHash(t.Context(), replaced)
	require.NoError(t, err)
	require.True(t, found)
	live.giveUpSeat(t, replacedRow.VaultID)

	removing := live.seatedVault(t)
	live.removeParticipant(t, removing, 1)

	for name, named := range map[string]string{
		"a first version no longer current":     superseded,
		"a vault this signer was replaced in":   replaced,
		"a roster naming a removed participant": removing,
	} {
		_, err := live.service.Admit(t.Context(), live.manifestFor(t, named))
		require.ErrorIs(t, err, errorz.VaultStateInvalid, "%s took an account", name)
		require.ErrorContains(t, err, "not this signer's current one")
	}

	require.Equal(t, int64(len(admitted)), live.count(t), "a refused admission created an account")
}

// A node a final version replaced holds no seat in the vault, and the vault
// takes no new account from it under any version it holds: not under the
// later version nor the first one, and not under a first version that is
// still the vault's current final one, which the version rules alone admit.
func TestAReplacedNodeRefusesKeyGeneration(t *testing.T) {
	t.Parallel()

	live := newAdmitLive(t, 1000)
	later := live.laterVersion(t, live.vaultHash, vault.VersionStatusFinal, 0)
	live.giveUpSeat(t, later.VaultID)

	stillFirst := live.anotherVault(t)
	stillFirstRow, found, err := postgres.NewVaultRepo(live.handle).GetByVaultHash(t.Context(), stillFirst)
	require.NoError(t, err)
	require.True(t, found)
	live.giveUpSeat(t, stillFirstRow.VaultID)

	for _, named := range []string{live.vaultHash, later.VaultHash, stillFirst} {
		_, err := live.service.Admit(t.Context(), live.manifestFor(t, named))
		require.ErrorIs(t, err, errorz.VaultStateInvalid)
		require.ErrorContains(t, err, "not this signer's current one")
	}

	// Under the current version of each vault the refusal also says the one
	// reason it is: this signer holds no seat there.
	for _, named := range []string{later.VaultHash, stillFirst} {
		_, err := live.service.Admit(t.Context(), live.manifestFor(t, named))
		require.ErrorIs(t, err, errorz.VaultNotParticipant)
	}

	require.Zero(t, live.count(t), "a refused admission created an account")
}

// An account whose version names a participant this signer knows was removed
// from the vault is refused at admission, so it never takes the vault's
// key-generation slot for a run the session guard would refuse.
func TestKeyGenerationNamingARemovedParticipantIsRefusedAtAdmission(t *testing.T) {
	t.Parallel()

	live := newAdmitLive(t, 1000)
	live.removeParticipant(t, live.vaultHash, 1)

	_, err := live.service.Admit(t.Context(), live.manifestFor(t, live.vaultHash))
	require.ErrorIs(t, err, errorz.VaultStateInvalid)
	require.ErrorContains(t, err, "not this signer's current one")

	require.Zero(t, live.count(t), "a refused admission created an account")
}

// A conflict between two final versions of one depth leaves the node's own
// version the vault's current final one, and the conflict itself refuses
// nothing: an account naming the node's own version is admitted, one naming
// the first version is refused as one naming any earlier version is, and one
// naming the conflicting version is unknown, since that version is not on the
// node's chain.
func TestKeyGenerationInAVaultWithAConflictRunsUnderTheCurrentVersion(t *testing.T) {
	t.Parallel()

	live := newAdmitLive(t, 1000)
	own := live.laterVersion(t, live.vaultHash, vault.VersionStatusFinal, 0)
	conflicting := live.recordConflict(t, own)

	_, err := live.service.Admit(t.Context(), live.manifestFor(t, live.vaultHash))
	require.ErrorIs(t, err, errorz.VaultStateInvalid)
	require.ErrorContains(t, err, "not this signer's current one")

	_, err = live.service.Admit(t.Context(), live.manifestFor(t, conflicting))
	require.ErrorIs(t, err, errorz.VaultNotFound)

	require.Zero(t, live.count(t), "a refused admission created an account")

	created, err := live.service.Admit(t.Context(), live.manifestFor(t, own.VaultHash))
	require.NoError(t, err)
	require.Equal(t, account.StateProvisioning, created.State)
}

// A conflict lets a key generation run under the node's own current final
// version only while no participant that version names was removed by the
// other version: such a roster is refused like any other naming a removed
// participant, and no account is created.
func TestKeyGenerationInAVaultWithAConflictRefusesAParticipantTheOtherVersionRemoved(t *testing.T) {
	t.Parallel()

	live := newAdmitLive(t, 1000)

	// A third holder, so a version that replaces one optional holder keeps a
	// quorum and is a successor at all.
	manifest := liveVaultManifest()
	third := uuid.MustParse("01993c3c-0000-7000-8000-0000000000c1")
	manifest.Participants = append(manifest.Participants, artifacts.Participant{
		SignerID: third, Seat: artifacts.NewSeat(third), IdentityKeyFingerprint: liveFingerprint(0x13),
		EncryptionKeyFingerprint: liveFingerprint(0x23),
	})
	manifest.AccessRule.Optional = append(manifest.AccessRule.Optional, third)

	first := seedAcceptedVault(t, live.handle, live.manager, manifest)
	own := live.laterVersion(t, first, vault.VersionStatusFinal, 0)
	live.recordConflict(t, own, 2)

	_, err := live.service.Admit(t.Context(), live.manifestFor(t, own.VaultHash))
	require.ErrorIs(t, err, errorz.VaultStateInvalid)
	require.ErrorContains(t, err, "not this signer's current one")

	require.Zero(t, live.count(t), "a refused admission created an account")
}

// An account naming a vault version off this signer's chain — a later
// version in any status it is stored in but final, or the first version of a vault this
// signer is still joining — is refused with exactly the answer a vault hash
// this signer never stored gets.
func TestAnAccountNamingAVersionOffTheChainAuthorisesNothing(t *testing.T) {
	t.Parallel()

	live := newAdmitLive(t, 1000)
	manifest := live.manifestFor(t, artifact.Hash([]byte("a vault version this signer never stored")))

	_, unknown := live.service.Admit(t.Context(), manifest)
	require.ErrorIs(t, unknown, errorz.VaultNotFound)

	names := map[string]string{"the first version of a joining vault": live.joiningVault(t)}

	for index, status := range vault.VersionStatusValues() {
		// A final version is on the chain; no later version is stored
		// expired_only, the status of a first version whose invitation expired.
		if status == vault.VersionStatusFinal || status == vault.VersionStatusExpiredOnly {
			continue
		}

		names["a later version that is "+string(status)] = live.laterVersion(t, live.vaultHash, status, index).VaultHash
	}

	for name, vaultHash := range names {
		manifest.VaultHash = vaultHash

		_, err := live.service.Admit(t.Context(), manifest)
		require.ErrorIs(t, err, errorz.VaultNotFound, "%s was not refused as unknown", name)
		require.Equal(t, unknown.Error(), err.Error(), "%s was refused unlike an unknown vault hash", name)
	}

	require.Zero(t, live.count(t), "a refused admission created an account")
}

// laterVersion stores version 1 of the vault with firstHash in a status: the
// same holders in their seats, its window shifted by nonce minutes so each
// call stores a version of its own. A final version also moves the vault's
// chain onto it.
func (l *admitLive) laterVersion(t *testing.T, firstHash string, status vault.VersionStatus, nonce int) vault.Version {
	t.Helper()

	vaults := postgres.NewVaultRepo(l.handle)
	versions := postgres.NewVaultVersionRepo(l.handle)

	parent, found, err := vaults.GetByVaultHash(t.Context(), firstHash)
	require.NoError(t, err)
	require.True(t, found)

	manifest := parent.Manifest
	manifest.Version = artifacts.VaultManifestVersion
	manifest.Sequence = 1
	manifest.PreviousVaultHash = firstHash
	manifest.Change = artifacts.ChangeReplacement
	manifest.CreatedAtUnixMs += time.Duration(nonce * int(time.Minute)).Milliseconds()
	// A successor keeps the seats of the version it follows.
	manifest.Participants = slices.Clone(parent.Manifest.Participants)

	require.NoError(t, manifest.Validate())

	received := liveNow()
	version := vault.Version{
		VaultID: parent.VaultID, VaultHash: manifest.Hash(), Sequence: 1,
		PreviousVaultHash: firstHash, Manifest: manifest, Status: status,
		ExpiresAt: time.UnixMilli(manifest.ExpiresAtUnixMs).UTC(), ReceivedAt: received, StatusAt: received,
	}

	switch status {
	case vault.VersionStatusFinal, vault.VersionStatusProvisional:
		version.Entry = &artifacts.LineageEntry{Manifest: manifest, Acceptances: nil}
	case vault.VersionStatusWithdrawn:
		version.WithdrawalCause = null.From(vault.WithdrawalCauseRejected)
	case vault.VersionStatusPending, vault.VersionStatusRemovalOffer:
		// Stored with the manifest alone.
	case vault.VersionStatusExpiredOnly:
		require.Fail(t, "a later version is never stored expired_only")
	default:
		require.Failf(t, "a status the fixture does not know", "%s", status)
	}

	require.NoError(t, l.manager.Do(t.Context(), func(ctx context.Context) error {
		_, _, lockErr := vaults.GetLockByVaultID(ctx, parent.VaultID)
		if lockErr != nil {
			return lockErr
		}

		insertErr := versions.InsertVersion(ctx, version)
		if insertErr != nil || status != vault.VersionStatusFinal {
			return insertErr
		}

		affected, advanceErr := vaults.AdvanceFinal(ctx, parent.VaultID, 1, received)
		if advanceErr == nil && affected != 1 {
			return werr.Wrapf(errSeedRows, "%d rows", affected)
		}

		return advanceErr
	}))

	return version
}

// joiningVault stores the row of a vault this signer is joining through a
// later version and answers the hash of the first version it holds.
func (l *admitLive) joiningVault(t *testing.T) string {
	t.Helper()

	manifest := liveVaultManifest()
	now := liveNow()
	row := &vault.Vault{
		VaultID: ids.VaultID(manifest.VaultID), State: vault.StateJoining, VaultHash: manifest.Hash(),
		Manifest: manifest, ReceivedAt: now, ExpiresAt: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
		Membership: vault.MembershipMember,
	}

	require.NoError(t, l.manager.Do(t.Context(), func(ctx context.Context) error {
		inserted, err := postgres.NewVaultRepo(l.handle).InsertJoining(ctx, row)
		if err == nil && !inserted {
			return werr.Wrapf(errSeedRows, "the joining vault was not inserted")
		}

		return err
	}))

	return manifest.Hash()
}

// joinedVault stores a vault this signer joined through version 1: the
// joining row, the version its managers accepted, the version final and the
// row joined at depth 1. It answers the hash of the first version.
func (l *admitLive) joinedVault(t *testing.T) string {
	t.Helper()

	first := l.joiningVault(t)
	proposal := l.laterVersion(t, first, vault.VersionStatusPending, 0)

	vaults := postgres.NewVaultRepo(l.handle)
	versions := postgres.NewVaultVersionRepo(l.handle)
	now := liveNow()
	decision := []byte("the managers' acceptance of the version this signer joined with")

	invitation := vault.Invitation{
		InvitationID: ids.NewInvitationID(), VaultID: proposal.VaultID, VaultHash: proposal.VaultHash,
		Kind: vault.InvitationKindReplacement, State: vault.InvitationStatePending,
		ExpiresAt: proposal.ExpiresAt, ReceivedAt: now, CreatedAt: now, UpdatedAt: now,
	}

	require.NoError(t, l.manager.Do(t.Context(), func(ctx context.Context) error {
		_, _, err := vaults.GetLockByVaultID(ctx, proposal.VaultID)
		if err != nil {
			return err
		}

		err = versions.InsertInvitation(ctx, invitation)
		if err != nil {
			return err
		}

		invitation.State = vault.InvitationStateAccepted
		invitation.Manager = &vault.StoredAcceptance{
			ArtifactBytes: decision,
			ArtifactHash:  artifact.Hash(decision), DecidedAt: now,
		}

		affected, err := versions.SetManagerDecision(ctx, invitation)
		if err == nil && affected != 1 {
			return werr.Wrapf(errSeedRows, "%d invitations decided", affected)
		}
		if err != nil {
			return err
		}

		entry := &artifacts.LineageEntry{Manifest: proposal.Manifest, Acceptances: nil}

		affected, err = versions.SetVersionStatus(ctx, proposal.VaultID, proposal.VaultHash, vault.VersionStatusFinal,
			null.Null[vault.WithdrawalCause]{}, entry, now)
		if err == nil && affected != 1 {
			return werr.Wrapf(errSeedRows, "%d versions made final", affected)
		}
		if err != nil {
			return err
		}

		affected, err = vaults.JoinChain(ctx, proposal.VaultID, 1, now)
		if err == nil && affected != 1 {
			return werr.Wrapf(errSeedRows, "%d vaults joined", affected)
		}

		return err
	}))

	return first
}

// removeParticipant records that a version of the vault with firstHash
// removed its participant at index.
func (l *admitLive) removeParticipant(t *testing.T, firstHash string, index int) {
	t.Helper()

	vaults := postgres.NewVaultRepo(l.handle)
	versions := postgres.NewVaultVersionRepo(l.handle)

	row, found, err := vaults.GetByVaultHash(t.Context(), firstHash)
	require.NoError(t, err)
	require.True(t, found)

	gone := row.Manifest.Participants[index]

	require.NoError(t, l.manager.Do(t.Context(), func(ctx context.Context) error {
		_, _, lockErr := vaults.GetLockByVaultID(ctx, row.VaultID)
		if lockErr != nil {
			return lockErr
		}

		return versions.AddRemoved(ctx, row.VaultID, []vault.RemovedParticipant{{
			SignerID: ids.SignerID(gone.SignerID), IdentityFingerprint: gone.IdentityKeyFingerprint,
			EncryptionFingerprint: gone.EncryptionKeyFingerprint,
			RemovedByVaultHash:    artifact.Hash([]byte("the version that removed it")),
		}}, liveNow())
	}))
}

// giveUpSeat records that a final version of the vault replaced this signer.
func (l *admitLive) giveUpSeat(t *testing.T, vaultID ids.VaultID) {
	t.Helper()

	vaults := postgres.NewVaultRepo(l.handle)

	require.NoError(t, l.manager.Do(t.Context(), func(ctx context.Context) error {
		_, _, err := vaults.GetLockByVaultID(ctx, vaultID)
		if err != nil {
			return err
		}

		affected, err := vaults.SetMembership(ctx, vaultID, vault.MembershipReplaced, liveNow())
		if err == nil && affected != 1 {
			return werr.Wrapf(errSeedRows, "%d rows", affected)
		}

		return err
	}))
}

// recordConflict records that another version of own's depth claims to be
// final beside it, and answers the other version's hash. With replaced, the
// other version is a successor of own's predecessor that gives the seats of
// the participants at those indexes to newcomers, and the holders it removed
// are recorded with the conflict under its hash, as a fork records them.
func (l *admitLive) recordConflict(t *testing.T, own vault.Version, replaced ...int) string {
	t.Helper()

	vaults := postgres.NewVaultRepo(l.handle)
	versions := postgres.NewVaultVersionRepo(l.handle)

	conflicting := own.Manifest
	conflicting.CreatedAtUnixMs -= time.Minute.Milliseconds()

	var removed []vault.RemovedParticipant

	if len(replaced) > 0 {
		parent, found, err := vaults.GetByVaultHash(t.Context(), own.PreviousVaultHash)
		require.NoError(t, err)
		require.True(t, found, "the conflict is built over a first version")

		conflicting = replacing(t, parent.Manifest, replaced)

		for _, holder := range vault.RemovedBy(parent.Manifest, conflicting) {
			removed = append(removed, vault.RemovedParticipant{
				SignerID: ids.SignerID(holder.SignerID), IdentityFingerprint: holder.IdentityKeyFingerprint,
				EncryptionFingerprint: holder.EncryptionKeyFingerprint, RemovedByVaultHash: conflicting.Hash(),
			})
		}

		require.Len(t, removed, len(replaced), "the other version removes exactly the replaced holders")
	}

	require.NoError(t, conflicting.Validate())

	require.NoError(t, l.manager.Do(t.Context(), func(ctx context.Context) error {
		_, _, err := vaults.GetLockByVaultID(ctx, own.VaultID)
		if err != nil {
			return err
		}

		if len(removed) > 0 {
			err = versions.AddRemoved(ctx, own.VaultID, removed, liveNow())
			if err != nil {
				return err
			}
		}

		recorded, err := versions.InsertConflict(ctx, own.VaultID, vault.Conflict{
			OwnVaultHash: own.VaultHash, ConflictingVaultHash: conflicting.Hash(),
			Own:         artifacts.LineageEntry{Manifest: own.Manifest, Acceptances: nil},
			Conflicting: artifacts.LineageEntry{Manifest: conflicting, Acceptances: nil},
			RecordedAt:  liveNow(),
		})
		if err == nil && !recorded {
			return werr.Wrapf(errSeedRows, "the conflict was not recorded")
		}

		return err
	}))

	return conflicting.Hash()
}

// replacing is version 1 after previous in which a newcomer takes the seat of
// each participant at the indexes and every other participant keeps its own,
// each seat named as previous names it. It is a successor of previous.
func replacing(t *testing.T, previous artifacts.VaultManifest, indexes []int) artifacts.VaultManifest {
	t.Helper()

	version := previous
	version.Version = artifacts.VaultManifestVersion
	version.Sequence = 1
	version.PreviousVaultHash = previous.Hash()
	version.Change = artifacts.ChangeReplacement
	version.Participants = slices.Clone(previous.Participants)
	version.AccessRule.Required = slices.Clone(previous.AccessRule.Required)
	version.AccessRule.Optional = slices.Clone(previous.AccessRule.Optional)

	swapped := map[uuid.UUID]uuid.UUID{}

	for i := range version.Participants {
		seat, _ := previous.SeatOf(version.Participants[i].SignerID)
		version.Participants[i].Seat = seat
	}

	for n, index := range indexes {
		newcomer := uuid.Must(uuid.NewV7())
		swapped[version.Participants[index].SignerID] = newcomer
		version.Participants[index].SignerID = newcomer
		version.Participants[index].IdentityKeyFingerprint = liveFingerprint(byte(0x31 + n))
		version.Participants[index].EncryptionKeyFingerprint = liveFingerprint(byte(0x41 + n))
	}

	for _, members := range []*[]uuid.UUID{&version.AccessRule.Required, &version.AccessRule.Optional} {
		for i, member := range *members {
			if newcomer, ok := swapped[member]; ok {
				(*members)[i] = newcomer
			}
		}
	}

	slices.SortFunc(version.Participants, func(left, right artifacts.Participant) int {
		return bytes.Compare(left.SignerID[:], right.SignerID[:])
	})
	version.AccessRule = version.AccessRule.Canonicalize()

	require.NoError(t, version.Validate())
	require.NoError(t, artifacts.CheckSuccessor(previous, version))

	return version
}
