package announcementresponder

import (
	"context"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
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
//   - a new run is answered by the run itself (runChange). The run the
//     admission ended in its stead stops its native work here first, once
//     the unit that ended it committed.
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

		return w.repeatRun(ctx, admitted.Run, pairing.ResponseKeyAttestation, frame)
	case transfer.OutcomeAdmitted:
		if admitted.Replaced != nil {
			w.relay.Abort(*admitted.Replaced)
		}

		return w.runChange(ctx, admitted, frame)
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

// repeatRun answers a frame that repeats the request of the node's run or
// self-test: its stored answer of class byte for byte once it succeeded, the
// verdict of its failure once it ended, and silence while it is pending or
// running. A repeat never runs it again: one a transient failure left
// pending or running without a registration in this process stays silent
// until its stored deadline, and a repeat after that ends it expired and
// tells the frame so. One registered in this process is silence whatever its
// deadline says: its own lease ends it.
func (w *Worker) repeatRun(
	ctx context.Context, run *account.Attempt, class pairing.ResponseClass, frame announcement,
) (*pairing.SignerFrame, error) {
	answered, live, err := settle(run, class, frame)
	if err != nil || !live || w.relay.Registered(run.AttemptID) {
		return answered, err
	}

	over, err := expired(run, 0, time.Time{}, w.now())
	if err != nil || !over {
		return nil, err
	}

	recorded, err := w.failNative(ctx, attemptRow{attemptID: run.AttemptID, kind: run.Kind},
		account.AttemptStateExpired, account.AttemptFailureDeadlinePassed)
	if err != nil || !recorded {
		return nil, err
	}

	return answerFrame(frame.subject, failureVerdict(account.AttemptFailureDeadlinePassed, frameOf(run))), nil
}

// runChange runs a run the admission stored and answers what it came to:
// the run begins, its native work runs (AttemptExecution.RunChange), and
// what it produced is stored by the unit that judges again whether the run
// may still store it (Transfers.StoreChange). The answer is built from the
// row that unit left, never from what the native work returned: a run
// ended meanwhile is answered by its own end. A failure of the native work
// ends the run with the failure it earns (refuseExecution).
func (w *Worker) runChange(
	ctx context.Context, admitted transfer.Admitted, frame announcement,
) (*pairing.SignerFrame, error) {
	run, inputs := admitted.Run, admitted.Inputs
	if run == nil || inputs == nil {
		return nil, werr.Wrapf(errorz.BackendFailure, "an admitted change came back without its run")
	}

	err := w.ceremonies.Begin(ctx, run.AttemptID)
	if err != nil {
		return nil, werr.Wrapf(err, "starting the change run")
	}

	result, release, err := w.execution.RunChange(ctx, ChangeRun{
		Attempt:    run,
		Manifest:   inputs.Manifest,
		Base:       inputs.Base,
		OldVersion: inputs.OldVersion,
		NewVersion: inputs.NewVersion,
		Quorum:     inputs.Quorum,
		Stays:      admitted.Decision.Role == transfer.RoleStays,
	})

	// Retain the registry slot through every outcome write, as a key
	// generation does.
	defer releaseAttempt(release)

	if err != nil {
		return w.refuseExecution(ctx, run, frame, err)
	}

	writeCtx, cancel := terminalContext(ctx)
	defer cancel()

	stored, err := w.transfers.StoreChange(writeCtx, transfer.ChangeOutcome{
		AttemptID: run.AttemptID,
		Inputs:    *inputs,
		Response:  artifact.SignedResponse(result.Attestation),
		Material:  result.Material,
	})
	if err != nil {
		return nil, werr.Wrapf(err, "storing the outcome of the change run")
	}

	answered, _, err := settle(stored, pairing.ResponseKeyAttestation, frame)

	return answered, err
}
