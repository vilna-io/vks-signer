//nolint:testpackage // exercises the unexported backupQueue (offer, take, done, held).
package announcementresponder

import (
	"bytes"
	"testing"
	"testing/synctest"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// backupFrameOf is a round start of a fresh round of vault.
func backupFrameOf(vault string) pairing.BackupFrame {
	return pairing.BackupFrame{
		Class:     pairing.BackupClassRoundStart,
		AccountID: ids.AccountID(uuid.New()),
		RoundID:   ids.RoundID(uuid.Must(uuid.NewV7())),
		VaultHash: vault,
	}
}

func vaultHash(tag byte) string {
	return "sha256:" + string(bytes.Repeat([]byte{'a' + tag%6}, 64))
}

// takeNow takes one frame as the backup strand does: a token from ready,
// then the frame whose turn it is, from a queue expected to hold one. An
// offer signals ready before it returns, so the token is there or never.
func takeNow(t *testing.T, queue *backupQueue) pairing.BackupFrame {
	t.Helper()

	select {
	case <-queue.ready:
	default:
		t.Fatal("the queue signalled no frame")
	}

	frame, ok := queue.pop()
	require.True(t, ok, "the queue held no frame")

	return frame
}

func TestTheBackupQueueDropsWhenFull(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		queue := newBackupQueue(16)

		for range 16 {
			require.True(t, queue.offer(backupFrameOf(vaultHash(0))))
		}

		offered := make(chan bool, 1)

		go func() { offered <- queue.offer(backupFrameOf(vaultHash(1))) }()

		taken := takeSettled(t, offered, "offering to a full queue blocked the reader")
		require.False(t, taken, "a full queue took a 17th frame")

		require.Equal(t, 16, queue.held())

		// A frame taken and not yet done still holds its place.
		frame := takeNow(t, queue)
		require.False(t, queue.offer(backupFrameOf(vaultHash(1))), "the frame being handled gave up its place")

		queue.done(frame.Key())
		require.True(t, queue.offer(backupFrameOf(vaultHash(1))), "a handled frame did not give its place back")
	})
}

func TestTheBackupQueueCoalescesARepeatedRound(t *testing.T) {
	t.Parallel()

	queue := newBackupQueue(4)
	frame := backupFrameOf(vaultHash(0))

	require.True(t, queue.offer(frame))

	later := frame
	later.RecoveryKeys = []pairing.SignedArtifact{{Canonical: []byte("later"), IdentitySignature: nil}}
	require.True(t, queue.offer(later), "a repeat of a queued round was refused")
	require.Equal(t, 1, queue.held(), "a repeated round took a second place")

	taken := takeNow(t, queue)
	require.Equal(t, later, taken, "the queue kept the earlier frame of the round")

	require.False(t, queue.offer(frame), "a repeat of the round being handled was queued beside it")
	require.Equal(t, 1, queue.held())

	queue.done(taken.Key())
	require.Zero(t, queue.held())

	// The same round under another class is other work.
	verify := frame
	verify.Class = pairing.BackupClassShareBackups
	require.True(t, queue.offer(frame))
	require.True(t, queue.offer(verify))
	require.Equal(t, 2, queue.held())
}

func TestTheBackupQueueServesVaultsInTurn(t *testing.T) {
	t.Parallel()

	queue := newBackupQueue(128)
	busy, quiet := vaultHash(0), vaultHash(1)

	for range 100 {
		require.True(t, queue.offer(backupFrameOf(busy)))
	}

	other := backupFrameOf(quiet)
	require.True(t, queue.offer(other))

	first := takeNow(t, queue)
	require.Equal(t, busy, first.VaultHash)
	queue.done(first.Key())

	second := takeNow(t, queue)
	require.Equal(t, other.Key(), second.Key(), "one vault's frames kept another vault waiting")
	queue.done(second.Key())

	for range 99 {
		frame := takeNow(t, queue)
		require.Equal(t, busy, frame.VaultHash)
		queue.done(frame.Key())
	}

	require.Zero(t, queue.held())
}

// A hub sending the largest copies the contract allows as fast as it can
// makes the queue hold at most its capacity of them at any moment, whatever
// it sends and however slowly the strand takes them.
func TestTheBackupQueueHoldsAtMostItsCapacity(t *testing.T) {
	t.Parallel()

	const capacity = 16

	copies := make([]pairing.SignedArtifact, 5)
	for index := range copies {
		copies[index] = pairing.SignedArtifact{
			Canonical:         bytes.Repeat([]byte{byte(index)}, backup.MaxShareBackupCanonicalBytes),
			IdentitySignature: bytes.Repeat([]byte{0x51}, 64),
		}
	}

	frameSize := 0
	for _, copied := range copies {
		frameSize += len(copied.Canonical)
	}

	// Five copies at their bound: the largest share_backups frame the
	// contract allows, about 1.3 MiB.
	require.Greater(t, frameSize, 5<<18, "the frame is not near 1.3 MiB")

	queue := newBackupQueue(capacity)
	accepted := 0

	for index := range 1000 {
		frame := backupFrameOf(vaultHash(byte(index)))
		frame.Class = pairing.BackupClassShareBackups
		frame.Backups = copies

		if queue.offer(frame) {
			accepted++
		}

		require.LessOrEqual(t, queue.held(), capacity, "the queue grew past its capacity")

		if index%100 == 99 {
			taken := takeNow(t, queue)
			queue.done(taken.Key())
		}
	}

	require.Equal(t, capacity+9, accepted, "the queue took more frames than it had room for")
}

// tryAbortOf is the try abort of a fresh attempt of account.
func tryAbortOf(accountID ids.AccountID) pairing.BackupFrame {
	return pairing.BackupFrame{
		Class: pairing.BackupClassTryAbort, AccountID: accountID,
		Abort: &pairing.CeremonyAbort{
			AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())), AccountID: accountID,
			AccountManifestHash: vaultHash(0),
		},
	}
}

// A try abort names no vault version, so it takes its turn by its account:
// the aborts of one account wait behind each other and not behind another
// account's, and a repeat of a waiting abort replaces it in its place.
func TestTheBackupQueueServesTryAbortsByTheirAccount(t *testing.T) {
	t.Parallel()

	queue := newBackupQueue(16)
	one, other := ids.AccountID(uuid.New()), ids.AccountID(uuid.New())

	first, second, theOther := tryAbortOf(one), tryAbortOf(one), tryAbortOf(other)
	for _, frame := range []pairing.BackupFrame{first, second, theOther} {
		require.True(t, queue.offer(frame))
	}

	repeated := first
	repeated.Abort = &pairing.CeremonyAbort{
		AttemptID: first.Abort.AttemptID, AccountID: one, AccountManifestHash: vaultHash(1),
	}
	require.True(t, queue.offer(repeated))
	require.Equal(t, 3, queue.held(), "a repeated abort took a second place")

	served := make([]pairing.BackupFrame, 0, 3)
	for range 3 {
		frame := takeNow(t, queue)
		queue.done(frame.Key())

		served = append(served, frame)
	}

	require.Equal(t, []pairing.BackupKey{first.Key(), theOther.Key(), second.Key()},
		[]pairing.BackupKey{served[0].Key(), served[1].Key(), served[2].Key()},
		"one account's aborts held another account's back")
	require.Equal(t, vaultHash(1), served[0].Abort.AccountManifestHash,
		"the later abort did not replace the waiting one")
}

// restoreRequestFrameOf is a restore request of account for seat under a fresh
// attempt.
func restoreRequestFrameOf(accountID ids.AccountID, seat string) pairing.BackupFrame {
	return pairing.BackupFrame{
		Class: pairing.BackupClassRestoreRequest, AccountID: accountID,
		Request: &pairing.RestoreRequest{
			AccountID: accountID, AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())), Seat: seat,
		},
	}
}

// Restore frames name no vault version, so they take their turn by their
// account: a hub flooding one account with requests and bundles keeps a
// round of another vault waiting behind one frame at most, never behind the
// whole flood.
func TestRestoreFramesTakeTurnsByAccount(t *testing.T) {
	t.Parallel()

	queue := newBackupQueue(16)
	flooded := ids.AccountID(uuid.New())

	for index := range 10 {
		frame := restoreRequestFrameOf(flooded, "urn:vks:seat:"+uuid.NewString())
		if index%2 == 1 {
			frame = pairing.BackupFrame{
				Class: pairing.BackupClassRestoreBundle, AccountID: flooded,
				Bundle: &pairing.RestoreBundle{AccountID: flooded, AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7()))},
			}
		}

		require.True(t, queue.offer(frame))
	}

	round := backupFrameOf(vaultHash(2))
	require.True(t, queue.offer(round))

	first := takeNow(t, queue)
	queue.done(first.Key())
	require.Equal(t, flooded, first.AccountID)

	second := takeNow(t, queue)
	queue.done(second.Key())
	require.Equal(t, round.Key(), second.Key(), "a flood of one account's restore frames held a round back")
}

// inventoryRequestOf is the hub's request for the copies of account in
// vault.
func inventoryRequestOf(vaultID ids.VaultID, accountID ids.AccountID) pairing.BackupFrame {
	return pairing.BackupFrame{Class: pairing.BackupClassInventoryRequest, VaultID: vaultID, AccountID: accountID}
}

// A repeated inventory request for the account being listed is dropped by
// the queue's same-key rule, so a hub repeating one request costs one read at
// a time; a repeat while the first still waits replaces it in its place, and
// the request for another account of the vault is work of its own, served
// in the vault's turn.
func TestARepeatedInventoryRequestWhileOneIsHandledIsDropped(t *testing.T) {
	t.Parallel()

	queue := newBackupQueue(4)
	vaultID, accountID := ids.VaultID(uuid.New()), ids.AccountID(uuid.New())
	request := inventoryRequestOf(vaultID, accountID)

	require.True(t, queue.offer(request))
	require.True(t, queue.offer(request), "a repeat of a waiting request was refused")
	require.Equal(t, 1, queue.held(), "a repeated request took a second place")

	handled := takeNow(t, queue)
	require.Equal(t, request.Key(), handled.Key())

	require.False(t, queue.offer(request), "a repeat of the request being handled was queued beside it")
	require.Equal(t, 1, queue.held())

	other := inventoryRequestOf(vaultID, ids.AccountID(uuid.New()))
	require.True(t, queue.offer(other), "the request for another account of the vault was dropped")

	queue.done(handled.Key())
	require.Equal(t, other.Key(), takeNow(t, queue).Key())
	queue.done(other.Key())
	require.True(t, queue.offer(request), "a handled request did not give its key back")
}
