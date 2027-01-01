package announcementresponder

import (
	"context"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// changeManifest admits a change of access an account manifest above key
// epoch zero asks for, and answers what the admission came to, about the
// attempt the frame names of the account the frame names:
//
//   - a refusal is answered with the verdict its reason earns
//     (refuseChange);
//   - a repeat of the node's run of the same request is answered from that
//     run: its stored answer once it ended, silence while it is pending or
//     running;
//   - a new run is answered by the run itself: nothing is said now. The run
//     the admission ended in its stead stops its native work here, once the
//     unit that ended it committed.
//
// A manifest that does not decode is judged as one: the judgement refuses
// it.
func (w *Worker) changeManifest(ctx context.Context, frame announcement) (*pairing.SignerFrame, error) {
	admitted, err := w.transfers.AdmitChange(ctx, changeFrameOf(frame))
	if err != nil {
		return nil, werr.Wrapf(err, "admitting the change of access")
	}

	switch admitted.Decision.Outcome {
	case transfer.OutcomeRepeat:
		if admitted.Run == nil {
			return nil, werr.Wrapf(errorz.BackendFailure, "a repeated change came back without its run")
		}

		answered, _, settleErr := settle(admitted.Run, pairing.ResponseKeyAttestation, frame)

		return answered, settleErr
	case transfer.OutcomeAdmitted:
		if admitted.Replaced != nil {
			w.relay.Abort(*admitted.Replaced)
		}

		return nil, nil //nolint:nilnil // a new run is answered by the run, not by its admission.
	case transfer.OutcomeRefused, transfer.OutcomeVerifyProofs:
		return refuseChange(admitted.Decision, "this change of access is not admitted", frame)
	default:
		return refuseChange(
			admitted.Decision,
			"this change of access was judged by an outcome this build does not name",
			frame,
		)
	}
}

// changeFrameOf is the change frame as the hub delivered it: the frame's own
// fields and the manifest's bytes, with their decoding when they decode.
func changeFrameOf(frame announcement) transfer.ChangeFrame {
	manifest, err := artifacts.DecodeAccountManifest(frame.Canonical)
	if err != nil {
		manifest = nil
	}

	return transfer.ChangeFrame{
		AccountID:      frame.AccountID,
		AttemptID:      frame.AttemptID,
		Manifest:       frame.Canonical,
		Decoded:        manifest,
		KeyEpoch:       frame.KeyEpoch,
		BaseKeyEpoch:   frame.BaseKeyEpoch,
		Quorum:         frame.QuorumSignerIDs,
		Proofs:         frame.SpentEpochProofs,
		StartsAtUnixMs: frame.StartsAtUnixMs,
		DeadlineUnixMs: frame.DeadlineUnixMs,
	}
}
