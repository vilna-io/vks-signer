package transfer_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
)

// Two frames that differ in any field the judgement reads make two requests,
// so a frame is a repeat of a run only when it asks for the same run: the
// account, the key epoch, the manifest's bytes, the base key epoch, T and
// its order, and every proof with its signature, including a proof moved to
// another place of the list. The attempt id, the start and the deadline make
// the same request.
func TestAChangeRequestCoversEveryFieldTheJudgementReads(t *testing.T) {
	t.Parallel()

	cast := newChangeCast()
	frame := cast.validChange().Frame
	frame.Proofs = []pairing.SignedArtifact{validProof(cast.b, 3), validProof(cast.n, 4)}
	request := transfer.ChangeRequestHash(frame)

	other := map[string]func(frame *transfer.ChangeFrame){
		"another account":        func(frame *transfer.ChangeFrame) { frame.AccountID = ids.AccountID(uuid.New()) },
		"another key epoch":      func(frame *transfer.ChangeFrame) { frame.KeyEpoch++ },
		"another base key epoch": func(frame *transfer.ChangeFrame) { frame.BaseKeyEpoch++ },
		"another manifest": func(frame *transfer.ChangeFrame) {
			frame.Manifest = append([]byte{0x01}, frame.Manifest...)
		},
		"another T":          func(frame *transfer.ChangeFrame) { frame.Quorum = ascending(cast.a, cast.c) },
		"T in another order": func(frame *transfer.ChangeFrame) { frame.Quorum = []ids.SignerID{frame.Quorum[1], frame.Quorum[0]} },
		"a member less in T": func(frame *transfer.ChangeFrame) { frame.Quorum = frame.Quorum[:1] },
		"another proof":      func(frame *transfer.ChangeFrame) { frame.Proofs[0] = validProof(cast.b, 5) },
		"another signature":  func(frame *transfer.ChangeFrame) { frame.Proofs[1] = forgedProof(cast.n, 4) },
		"the proofs in another order": func(frame *transfer.ChangeFrame) {
			frame.Proofs = []pairing.SignedArtifact{frame.Proofs[1], frame.Proofs[0]}
		},
		"a proof less": func(frame *transfer.ChangeFrame) { frame.Proofs = frame.Proofs[:1] },
		"no proofs":    func(frame *transfer.ChangeFrame) { frame.Proofs = nil },
	}

	for name, change := range other {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			changed := frame
			changed.Quorum = append([]ids.SignerID(nil), frame.Quorum...)
			changed.Proofs = append([]pairing.SignedArtifact(nil), frame.Proofs...)
			change(&changed)

			require.NotEqual(t, request, transfer.ChangeRequestHash(changed))
		})
	}

	same := frame
	same.AttemptID = ids.AttemptID(uuid.New())
	same.StartsAtUnixMs += time.Minute.Milliseconds()
	same.DeadlineUnixMs += time.Hour.Milliseconds()

	require.Equal(t, request, transfer.ChangeRequestHash(same), "the attempt id or the times made another request")
}

// A run's request reads back as the frame made it: the account, the key
// epoch, the manifest's exact bytes, the base key epoch and T in the
// frame's order. Bytes that are not a request are refused.
func TestAChangeRequestReadsBackAsTheFrameMadeIt(t *testing.T) {
	t.Parallel()

	cast := newChangeCast()
	frame := cast.validChange().Frame
	frame.Quorum = []ids.SignerID{frame.Quorum[1], frame.Quorum[0]}
	frame.Proofs = []pairing.SignedArtifact{validProof(cast.b, 3)}

	stored, err := transfer.DecodeChangeRequest(transfer.ChangeRequest(frame))
	require.NoError(t, err)

	require.Equal(t, transfer.StoredRequest{
		AccountID: frame.AccountID, KeyEpoch: frame.KeyEpoch, Manifest: frame.Manifest,
		BaseKeyEpoch: frame.BaseKeyEpoch, Quorum: frame.Quorum,
	}, stored)

	_, err = transfer.DecodeChangeRequest([]byte("not a request"))
	require.ErrorIs(t, err, transfer.ErrChangeRequestMalformed)
}
