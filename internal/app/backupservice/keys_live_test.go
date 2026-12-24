package backupservice_test

import (
	"errors"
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
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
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

// No vault gets a key unless its current final version seats the node while
// it holds the seat and the vault is not restored from a backup, and none
// gets a second one. For none of them is the library called.
func TestNoKeyIsIssuedWithoutTheConditions(t *testing.T) {
	t.Parallel()

	live := newNode(t)

	held := live.joined(t)
	first, err := live.keys(t).IssueDue(t.Context(), backup.KeyPassBatch)
	require.NoError(t, err)
	require.Len(t, first, 1)

	refused := map[string]ids.VaultID{
		"expired":  live.firstVersion(t, vault.StateExpired),
		"invited":  live.firstVersion(t, vault.StateInvited),
		"rejected": live.firstVersion(t, vault.StateRejected),
		"joining":  live.joining(t),
		"replaced": live.replaced(t),
		"restored": live.restored(t),
		"key held": ids.VaultID(held.Manifest.VaultID),
		"no final": live.shortChain(t),
	}

	library := &watchedLibrary{Library: live.self.Backend}

	issued, err := live.keys(t, func(p *backupservice.KeysParams) { p.Library = library }).
		IssueDue(t.Context(), backup.KeyPassBatch)
	require.NoError(t, err)
	require.Empty(t, issued)
	require.Zero(t, library.calls(), "the library was called for a vault that gets no key")

	stored := live.storedKeys(t)
	require.Len(t, stored, 1)

	for name, vaultID := range refused {
		if name == "key held" {
			continue
		}

		require.Empty(t, live.issuedEvents(t, vaultID), name)
	}
}

// A first version the node's managers accepted gets its key although no
// account is ever made on it, and the key stays.
func TestAKeyIsIssuedForAFirstVersionThatNeverBecomesActive(t *testing.T) {
	t.Parallel()

	live := newNode(t)
	vaultID := live.firstVersion(t, vault.StateAccepted)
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
	live.firstVersion(t, vault.StateAccepted)

	var manager *watchedManager

	outside := func(what string) func() {
		return func() { assert.Zero(t, manager.open.Load(), "%s ran inside a unit or a consistent read", what) }
	}

	library := &watchedLibrary{Library: live.self.Backend, before: outside("the library")}
	sealing := &watchedCustody{
		Custody: custody{custodian: live.self.Custodian},
		before:  func(*secret.Buf) { outside("sealing")() },
	}
	signer := &watchedSigner{Signer: live.self.Custodian, before: outside("signing")}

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

	run := func(done chan<- passResult) {
		issued, err := live.keys(t, compose).IssueDue(t.Context(), backup.KeyPassBatch)
		done <- passResult{issued: issued, err: err}
	}

	firstDone, secondDone := make(chan passResult, 1), make(chan passResult, 1)

	go run(firstDone)
	pgtest.AwaitBlockedWriters(t, live.database, 1, raceWait, "the first pass does not reach the insert")

	go run(secondDone)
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

// One pass issues at most its limit of keys, and a vault judged ineligible
// does not hold the pass up: with more ineligible vaults than the limit
// ahead of an eligible one, the eligible one still gets its key.
func TestTheIssuePassIsBounded(t *testing.T) {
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

	for range backup.KeyPassBatch {
		live.shortChain(t)
	}

	// The eligible vault is created after every ineligible one, so the list
	// of vaults without a key reaches it only past all of them.
	time.Sleep(2 * time.Millisecond)

	eligible := ids.VaultID(live.joined(t).Manifest.VaultID)

	last, err := keys.IssueDue(t.Context(), backup.KeyPassBatch)
	require.NoError(t, err)
	require.Len(t, last, 1)
	require.Equal(t, eligible, last[0].VaultID)
	require.Len(t, live.storedKeys(t), 21)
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
		signer.before = func() {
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
	restoring := &watchedSigner{Signer: live.self.Custodian, before: func() { live.markRestored(t, vaultID) }}

	compose := func(p *backupservice.KeysParams) { p.Library, p.Signer = refusedUnderLock, restoring }

	issued, err := live.keys(t, compose).IssueDue(t.Context(), backup.KeyPassBatch)
	require.NoError(t, err)
	require.Empty(t, issued, "a vault marked restored before the unit got its key")
	requireZeroed(t, refusedUnderLock.keys())
	require.Len(t, live.storedKeys(t), 1)
}
