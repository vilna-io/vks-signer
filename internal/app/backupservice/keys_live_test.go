package backupservice_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/backupservice"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/backuptest"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// raceWait bounds how long a race test waits for a writer to reach the
// point it is held at.
const raceWait = 30 * time.Second

// A vault whose current final version seats the node gets one recovery key:
// issue 1, announced under the node's identity as the only issue it holds,
// sealed so that it opens under that vault and issue alone, stored with one
// audit event over the announcement. A second pass issues nothing.
func TestAKeyIsIssuedOnceForAVaultWithAFinalVersionAndASeat(t *testing.T) {
	t.Parallel()

	live := newNode(t)
	version := live.certified(t)
	vaultID := ids.VaultID(version.VaultID)
	keys := live.keys(t)

	issued, err := keys.IssueDue(t.Context(), backup.KeyPassBatch)
	require.NoError(t, err)
	require.Len(t, issued, 1)

	key := issued[0]
	requireAnnounced(t, live.self, vaultID, key)

	stored, found, err := postgres.NewRecoveryKeyRepo(live.owner).Newest(t.Context(), vaultID)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, key.PublicKey, stored.PublicKey)
	require.Equal(t, key.Announcement, stored.Announcement)
	require.Equal(t, key.Sealed, stored.Sealed)

	opened, err := live.self.Custodian.Recovery().Open(t.Context(),
		domainsigner.RecoveryKeyBinding{VaultID: vaultID, Issue: 1}, stored.Sealed)
	require.NoError(t, err)
	t.Cleanup(opened.Zero)
	require.NotZero(t, opened.Len())
	require.False(t, allZero(opened.Bytes()))

	_, err = live.self.Custodian.Recovery().Open(t.Context(),
		domainsigner.RecoveryKeyBinding{VaultID: vaultID, Issue: 2}, stored.Sealed)
	require.Error(t, err, "the sealed key opens under another issue")

	payload := artifact.Hash(artifact.Signed{
		Canonical: key.Announcement.Canonical, IdentitySignature: key.Announcement.IdentitySignature,
	}.Encode())
	require.Equal(t, []string{payload}, live.issuedEvents(t, vaultID))

	again, err := keys.IssueDue(t.Context(), backup.KeyPassBatch)
	require.NoError(t, err)
	require.Empty(t, again)
	require.Len(t, live.storedKeys(t), 1)
	require.Len(t, live.issuedEvents(t, vaultID), 1)
}

// Every vault the store lists is judged by the service itself: with a store
// that lists every vault row of the node, none gets a key unless its current
// final version seats the node while it holds the seat and the vault is not
// restored from a backup, and none gets a second one; the library is called
// for the one vault that is due a key alone, an accepted first version with
// no account. A row the product never writes neither panics nor gets a key.
func TestTheServiceRefusesEveryVaultWithoutTheConditions(t *testing.T) {
	t.Parallel()

	live := newNode(t)

	held := live.joined(t)
	first, err := live.keys(t).IssueDue(t.Context(), backup.KeyPassBatch)
	require.NoError(t, err)
	require.Len(t, first, 1)

	refused := map[string]ids.VaultID{
		"expired":        live.firstVersion(t, backuptest.StoreExpired),
		"invited":        live.firstVersion(t, backuptest.StoreInvited),
		"rejected":       live.firstVersion(t, backuptest.StoreRejected),
		"joining":        live.joining(t),
		"replaced":       live.replaced(t),
		"restored":       live.restored(t),
		"unexpected row": live.unexpectedRow(t),
	}
	due := live.firstVersion(t, backuptest.StoreAccepted)

	library := &watchedLibrary{Library: live.self.Backend}

	issued, err := live.keys(t, func(p *backupservice.KeysParams) {
		p.Library, p.Keys = library, listingStore{KeyStore: p.Keys, database: live.database}
	}).IssueDue(t.Context(), backup.KeyPassBatch)
	require.NoError(t, err)
	require.Len(t, issued, 1)
	require.Equal(t, due, issued[0].VaultID)
	require.Equal(t, 1, library.calls(), "the library was called for a vault that gets no key")

	require.Len(t, live.storedKeys(t), 2)
	require.Len(t, live.issuedEvents(t, ids.VaultID(held.Manifest.VaultID)), 1, "a vault got a second key")

	for name, vaultID := range refused {
		require.Empty(t, live.issuedEvents(t, vaultID), name)
	}
}

// A vault that stops being due a key between the first judgement and the
// unit -- marked restored, or its seat given up, while the announcement is
// signed -- is refused under the vault's lock: its key is made, zeroed and
// discarded, and nothing is stored.
func TestAVaultThatChangesBeforeTheUnitIsRefusedUnderTheLock(t *testing.T) {
	t.Parallel()

	live := newNode(t)
	restored := live.joined(t)
	leaving := live.joined(t)

	changes := map[ids.VaultID]func(){
		ids.VaultID(restored.Manifest.VaultID): func() { live.markRestored(t, ids.VaultID(restored.Manifest.VaultID)) },
		ids.VaultID(leaving.Manifest.VaultID):  func() { live.giveUpSeat(t, leaving) },
	}

	library := &watchedLibrary{Library: live.self.Backend}
	signer := &watchedSigner{Signer: live.self.Custodian, before: func(vaultID ids.VaultID) { changes[vaultID]() }}

	issued, err := live.keys(t, func(p *backupservice.KeysParams) {
		p.Library, p.Signer, p.Keys = library, signer, listingStore{KeyStore: p.Keys, database: live.database}
	}).IssueDue(t.Context(), backup.KeyPassBatch)
	require.NoError(t, err)
	require.Empty(t, issued, "a vault that changed before the unit got its key")
	require.Equal(t, 2, library.calls(), "the first judgement did not let both vaults through")
	require.Equal(t, int32(2), signer.signed.Load())
	require.Empty(t, live.storedKeys(t))
	requireZeroed(t, library.keys())
}

// A first version the node's managers accepted gets its key although no
// account is ever made on it, and the key stays.
func TestAKeyIsIssuedForAFirstVersionThatNeverBecomesActive(t *testing.T) {
	t.Parallel()

	live := newNode(t)
	vaultID := live.firstVersion(t, backuptest.StoreAccepted)
	keys := live.keys(t)

	issued, err := keys.IssueDue(t.Context(), backup.KeyPassBatch)
	require.NoError(t, err)
	require.Len(t, issued, 1)
	requireAnnounced(t, live.self, vaultID, issued[0])

	newest, err := keys.Newest(t.Context())
	require.NoError(t, err)
	require.Len(t, newest, 1)
	require.Equal(t, issued[0].Announcement, newest[0].Announcement)
	require.Len(t, live.storedKeys(t), 1)
}

// Newest hands out the key of every vault where the node would still issue
// one, and none of a vault it gave its seat up in or that is marked as
// restored from a backup.
func TestNewestSkipsRestoredAndReplacedVaults(t *testing.T) {
	t.Parallel()

	live := newNode(t)
	kept := live.joined(t)
	restored := live.joined(t)
	leaving := live.joined(t)
	keys := live.keys(t)

	issued, err := keys.IssueDue(t.Context(), backup.KeyPassBatch)
	require.NoError(t, err)
	require.Len(t, issued, 3)

	live.markRestored(t, ids.VaultID(restored.Manifest.VaultID))

	live.giveUpSeat(t, leaving)

	newest, err := keys.Newest(t.Context())
	require.NoError(t, err)
	require.Len(t, newest, 1)
	require.Equal(t, ids.VaultID(kept.Manifest.VaultID), newest[0].VaultID)
	requireAnnounced(t, live.self, newest[0].VaultID, newest[0])
	require.Len(t, live.storedKeys(t), 3, "a key is never deleted")
}

// Neither a library, a custody nor an identity call of an issue runs while
// the service holds a unit or a consistent read open.
func TestIssuingSignsAndSealsOutsideTheUnit(t *testing.T) {
	t.Parallel()

	live := newNode(t)
	live.joined(t)
	live.firstVersion(t, backuptest.StoreAccepted)

	var manager *watchedManager

	outside := func(what string) func() {
		return func() { assert.Zero(t, manager.open.Load(), "%s ran inside a unit or a consistent read", what) }
	}

	library := &watchedLibrary{Library: live.self.Backend, before: outside("the library")}
	sealing := &watchedCustody{
		Custody: custody{custodian: live.self.Custodian},
		before:  func(*secret.Buf) { outside("sealing")() },
	}
	signer := &watchedSigner{Signer: live.self.Custodian, before: func(ids.VaultID) { outside("signing")() }}

	issued, err := live.keys(t, func(p *backupservice.KeysParams) {
		manager = &watchedManager{Manager: p.Manager}
		p.Manager, p.Library, p.Custody, p.Signer = manager, library, sealing, signer
	}).IssueDue(t.Context(), backup.KeyPassBatch)
	require.NoError(t, err)
	require.Len(t, issued, 2)
	require.Equal(t, 2, library.calls())
	require.Equal(t, int32(2), signer.signed.Load())
}

// Two passes that race over one vault store one key: the second waits on
// the vault lock while the first is inside its insert, and finds the key
// under the lock. Its signed announcement is discarded and one audit event
// is written.
func TestTwoPassesRacingIssueOneKey(t *testing.T) {
	t.Parallel()

	live := newNode(t)
	vaultID := ids.VaultID(live.joined(t).Manifest.VaultID)

	barrier := pgtest.InstallInsertBarrier(t, live.database, "recovery_keys")
	release := pgtest.HoldInsertBarrier(t, live.database, barrier)

	signer := &watchedSigner{Signer: live.self.Custodian}
	library := &watchedLibrary{Library: live.self.Backend}
	compose := func(p *backupservice.KeysParams) { p.Signer, p.Library = signer, library }

	type passResult struct {
		issued []backup.OwnKey
		err    error
	}

	run := func(keys *backupservice.Keys, done chan<- passResult) {
		issued, err := keys.IssueDue(t.Context(), backup.KeyPassBatch)
		done <- passResult{issued: issued, err: err}
	}

	firstKeys, secondKeys := live.keys(t, compose), live.keys(t, compose)
	firstDone, secondDone := make(chan passResult, 1), make(chan passResult, 1)

	go run(firstKeys, firstDone)
	pgtest.AwaitBlockedWriters(t, live.database, 1, raceWait, "the first pass does not reach the insert")

	go run(secondKeys, secondDone)
	pgtest.AwaitRowLockWaiters(t, live.database, 1, raceWait, "the second pass does not wait on the vault lock")

	release()

	first, second := <-firstDone, <-secondDone
	require.NoError(t, first.err)
	require.NoError(t, second.err)
	require.Len(t, first.issued, 1)
	require.Empty(t, second.issued, "the pass that lost the race returned a key it did not store")

	stored := live.storedKeys(t)
	require.Len(t, stored, 1)
	require.Equal(t, first.issued[0].Announcement.Canonical, stored[0].announcement)
	require.Equal(t, int32(2), signer.signed.Load(), "both passes signed an announcement")
	require.Len(t, live.issuedEvents(t, vaultID), 1)
	requireZeroed(t, library.keys())
}

// One pass issues at most its limit of keys; the next one issues the rest.
func TestAPassIssuesAtMostItsLimit(t *testing.T) {
	t.Parallel()

	live := newNode(t)

	for range 20 {
		live.joined(t)
	}

	keys := live.keys(t)

	issued, err := keys.IssueDue(t.Context(), backup.KeyPassBatch)
	require.NoError(t, err)
	require.Len(t, issued, backup.KeyPassBatch)
	require.Len(t, live.storedKeys(t), backup.KeyPassBatch)

	rest, err := keys.IssueDue(t.Context(), backup.KeyPassBatch)
	require.NoError(t, err)
	require.Len(t, rest, 4)
}

// A pass handles at most its limit of vaults, issued or failed alike, so
// vaults whose sealing keeps failing cost at most limit library calls a pass,
// and a pass returns their failures. The passes go on where the last one
// stopped, so with more failing vaults than the limit every vault is reached
// within ceil(n/limit)+1 passes, the eligible one after them included, and a
// short page sends the next pass back to the first vault.
func TestAPassHandlesAtMostItsLimitOfVaults(t *testing.T) {
	t.Parallel()

	const vaults = 2*backup.KeyPassBatch + 3

	live := newNode(t)

	all := make([]ids.VaultID, 0, vaults)
	for range vaults {
		all = append(all, ids.VaultID(live.joined(t).Manifest.VaultID))
	}

	// The store lists vaults in the order of their ids: every vault but the
	// greatest fails, so the eligible one is listed after all of them.
	slices.SortFunc(all, ids.VaultID.Compare)
	eligible := all[len(all)-1]

	sealing := &failingCustody{Custody: custody{custodian: live.self.Custodian}, failing: map[ids.VaultID]bool{}}
	for _, vaultID := range all[:len(all)-1] {
		sealing.failing[vaultID] = true
	}

	library := &watchedLibrary{Library: live.self.Backend}
	keys := live.keys(t, func(p *backupservice.KeysParams) { p.Library, p.Custody = library, sealing })

	passes := (vaults+backup.KeyPassBatch-1)/backup.KeyPassBatch + 1
	reached := map[ids.VaultID]bool{}

	stored := make([]backup.OwnKey, 0, 1)
	askedByPass := make([][]ids.VaultID, 0, passes)

	for pass := range passes {
		before := library.calls()

		issued, err := keys.IssueDue(t.Context(), backup.KeyPassBatch)
		stored = append(stored, issued...)

		asked := sealing.takeAsked()
		askedByPass = append(askedByPass, asked)
		require.LessOrEqual(t, library.calls()-before, backup.KeyPassBatch, "pass %d", pass)
		require.Len(t, asked, library.calls()-before, "pass %d", pass)
		require.ErrorIs(t, err, errSealRefused, "pass %d", pass)

		failed := strings.Count(err.Error(), "issuing the recovery key of vault")
		require.LessOrEqual(t, failed, backup.KeyPassBatch, "pass %d", pass)

		for _, vaultID := range asked {
			reached[vaultID] = true

			if sealing.failing[vaultID] {
				require.Contains(t, err.Error(), vaultID.String(), "pass %d", pass)
			}
		}
	}

	require.Len(t, reached, vaults, "a vault was not reached")
	require.Len(t, stored, 1)
	require.Equal(t, eligible, stored[0].VaultID)
	requireZeroed(t, library.keys())

	// The pass that reached the eligible vault ended on a short page, so the
	// one after it started again from the first vault.
	require.Equal(t, all[:backup.KeyPassBatch], askedByPass[0])
	require.Equal(t, all[2*backup.KeyPassBatch:], askedByPass[passes-2])
	require.Equal(t, all[:backup.KeyPassBatch], askedByPass[passes-1])
}

// Newest skips a vault whose key row the node cannot decode and reports it:
// the keys of the other vaults are still handed out.
func TestNewestSkipsAVaultItCannotRead(t *testing.T) {
	t.Parallel()

	live := newNode(t)

	for range 3 {
		live.joined(t)
	}

	keys := live.keys(t)

	issued, err := keys.IssueDue(t.Context(), backup.KeyPassBatch)
	require.NoError(t, err)
	require.Len(t, issued, 3)

	vaultIDs := make([]ids.VaultID, 0, len(issued))
	for _, key := range issued {
		vaultIDs = append(vaultIDs, key.VaultID)
	}

	slices.SortFunc(vaultIDs, ids.VaultID.Compare)
	unreadable := vaultIDs[0]

	_, err = live.database.Owner.Exec(t.Context(),
		"UPDATE recovery_keys SET sealed_private_key = '\\x01'::bytea WHERE vault_id = $1", unreadable.UUID())
	require.NoError(t, err)

	newest, err := keys.Newest(t.Context())
	require.Error(t, err)
	require.Contains(t, err.Error(), unreadable.String())

	handed := make([]ids.VaultID, 0, len(newest))
	for _, key := range newest {
		handed = append(handed, key.VaultID)
	}

	require.Equal(t, vaultIDs[1:], handed)
}

// The recovery private key is zeroed however an issue ends: stored, refused
// under the lock, failed to seal, failed to sign, or ended by a panic. It is
// zeroed before the announcement is signed.
func TestTheRecoveryPrivateKeyIsZeroedOnEveryPath(t *testing.T) {
	t.Parallel()

	live := newNode(t)
	live.joined(t)

	errCustody := errors.New("custody refused")

	cases := map[string]struct {
		custody func(*watchedCustody)
		signer  func(*watchedSigner)
		panics  bool
		fails   bool
	}{
		"sealing fails": {
			custody: func(c *watchedCustody) {
				c.seal = func(*secret.Buf) (secret.Sealed, error) { return secret.Sealed{}, errCustody }
			},
			fails: true,
		},
		"signing fails": {
			signer: func(s *watchedSigner) {
				s.sign = func() (artifact.Signed, error) { return artifact.Signed{}, errCustody }
			},
			fails: true,
		},
		"sealing panics": {
			custody: func(c *watchedCustody) {
				c.seal = func(*secret.Buf) (secret.Sealed, error) { panic("custody") }
			},
			panics: true,
		},
		"stored": {},
	}

	for _, name := range []string{"sealing fails", "signing fails", "sealing panics", "stored"} {
		tc := cases[name]
		library := &watchedLibrary{Library: live.self.Backend}
		sealing := &watchedCustody{Custody: custody{custodian: live.self.Custodian}}
		signer := &watchedSigner{Signer: live.self.Custodian}
		signer.before = func(ids.VaultID) {
			for _, key := range library.keys() {
				assert.True(t, allZero(key.Bytes()), "%s: the private key is still in the clear when signing", name)
			}
		}

		if tc.custody != nil {
			tc.custody(sealing)
		}

		if tc.signer != nil {
			tc.signer(signer)
		}

		keys := live.keys(t, func(p *backupservice.KeysParams) {
			p.Library, p.Custody, p.Signer = library, sealing, signer
		})

		if tc.panics {
			require.Panics(t, func() { _, _ = keys.IssueDue(t.Context(), backup.KeyPassBatch) }, name)
		} else {
			issued, err := keys.IssueDue(t.Context(), backup.KeyPassBatch)
			if tc.fails {
				require.ErrorIs(t, err, errCustody, name)
				require.Empty(t, issued, name)
			} else {
				require.NoError(t, err, name)
				require.Len(t, issued, 1, name)
			}
		}

		requireZeroed(t, library.keys())
	}

	refusedUnderLock := &watchedLibrary{Library: live.self.Backend}
	vaultID := ids.VaultID(live.joined(t).Manifest.VaultID)
	restoring := &watchedSigner{
		Signer: live.self.Custodian, before: func(ids.VaultID) { live.markRestored(t, vaultID) },
	}

	compose := func(p *backupservice.KeysParams) { p.Library, p.Signer = refusedUnderLock, restoring }

	issued, err := live.keys(t, compose).IssueDue(t.Context(), backup.KeyPassBatch)
	require.NoError(t, err)
	require.Empty(t, issued, "a vault marked restored before the unit got its key")
	requireZeroed(t, refusedUnderLock.keys())
	require.Len(t, live.storedKeys(t), 1)
}
