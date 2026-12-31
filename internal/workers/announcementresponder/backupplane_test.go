package announcementresponder_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// The backup plane hands the try aborts of one session to the transfers.
// Everything here runs against doubles the test reads.

// abortingPlane is the backup plane aborting tries through transfers.
func abortingPlane(transfers *fakeTransfers) *workersannouncementresponder.BackupPlane {
	return workersannouncementresponder.NewBackupPlane(workersannouncementresponder.BackupPlaneParams{
		Transfers: transfers,
	})
}

// tryAbort is the hub's abort of an attempt as the session offers it to
// the backup strand.
func tryAbort() pairing.BackupFrame {
	accountID := ids.AccountID(uuid.New())

	return pairing.BackupFrame{
		Class: pairing.BackupClassTryAbort, AccountID: accountID,
		Abort: &pairing.CeremonyAbort{
			AttemptID: ids.AttemptID(uuid.New()), AccountID: accountID, AccountManifestHash: "sha256:" + hostileHex,
		},
	}
}

// hostileHex stands for a hash the hub chose.
const hostileHex = "5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed"

// A try abort reaches the transfers as the hub sent it, and is never
// answered: an abort is a statement, and the node has nothing to say back.
// A failure of the node's own comes back as the stage's error.
func TestATryAbortReachesTheTransfersAndIsNotAnswered(t *testing.T) {
	t.Parallel()

	transfers := new(fakeTransfers)
	session := abortingPlane(transfers).Attach()
	frame := tryAbort()

	require.NoError(t, session.Handle(t.Context(), frame))
	require.Equal(t, []pairing.CeremonyAbort{*frame.Abort}, transfers.abortCalls())

	failing := &fakeTransfers{abortErr: errors.New("the database is away")}
	session = abortingPlane(failing).Attach()

	require.ErrorIs(t, session.Handle(t.Context(), tryAbort()), failing.abortErr)
}
