//nolint:testpackage // exercises the unexported backupQueue (offer, take, done, held).
package announcementresponder

import (
	"bytes"
	"testing"
	"testing/synctest"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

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

// The queue holds at most its capacity, the abort being handled included:
// an offer to a full queue is refused without blocking the reader, and a
// handled abort gives its place back.
func TestTheBackupQueueDropsWhenFull(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		queue := newBackupQueue(16)

		for range 16 {
			require.True(t, queue.offer(tryAbortOf(ids.AccountID(uuid.New()))))
		}

		offered := make(chan bool, 1)

		go func() { offered <- queue.offer(tryAbortOf(ids.AccountID(uuid.New()))) }()

		taken := takeSettled(t, offered, "offering to a full queue blocked the reader")
		require.False(t, taken, "a full queue took a 17th frame")

		require.Equal(t, 16, queue.held())

		// A frame taken and not yet done still holds its place.
		frame := takeNow(t, queue)
		require.False(t, queue.offer(tryAbortOf(ids.AccountID(uuid.New()))),
			"the frame being handled gave up its place")

		queue.done(frame.Key())
		require.True(t, queue.offer(tryAbortOf(ids.AccountID(uuid.New()))),
			"a handled frame did not give its place back")
	})
}

// A repeat of the abort being handled is not queued beside it, and once it
// is done the same abort is work again.
func TestTheBackupQueueDropsARepeatOfTheAbortBeingHandled(t *testing.T) {
	t.Parallel()

	queue := newBackupQueue(4)
	frame := tryAbortOf(ids.AccountID(uuid.New()))

	require.True(t, queue.offer(frame))

	taken := takeNow(t, queue)
	require.False(t, queue.offer(frame), "a repeat of the abort being handled was queued beside it")
	require.Equal(t, 1, queue.held())

	queue.done(taken.Key())
	require.Zero(t, queue.held())
	require.True(t, queue.offer(frame), "a handled abort could not be offered again")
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
