package accountservice

import (
	"context"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// This file is one concern of the ceremony half: what an attempt's terminal
// result commits — the response bytes, the material it produced, the epoch
// move it earns and the audit link, in one transaction each.

// Outcome is one attempt's terminal success: the exact response bytes it
// produced, the material it created where it created any, and the epoch state
// it earns.
type Outcome struct {
	AttemptID ids.AttemptID
	// Response is the COMPLETE answer this attempt produced, quorum signature
	// included. A store that kept only the artifact pair would answer a
	// reannouncement with a frame that is neither the bytes nor the shape of
	// the first one.
	Response   artifact.Response
	Material   *account.Material
	EpochState account.EpochState
	AuditEvent audit.EventType
}

// Succeed commits one attempt's success: the response bytes on the attempt,
// the material it produced, the epoch transition it earns and the audit event
// that records it, in ONE transaction. Nothing is
// re-signed on a later announcement — the bytes stored here are the bytes
// resent.
//
// What comes back is the attempt AS COMMITTED, and the caller answers the Hub
// from it rather than from what it handed in. The two differ in exactly one
// situation and it is the one that matters: an attempt that had already gone
// terminal is not rewritten, so this call commits nothing — and a caller that
// answered from its own outcome would put an attestation on the wire that no
// row holds, with the sealed share it came with silently dropped.
func (c *Ceremonies) Succeed(ctx context.Context, outcome Outcome) (*account.Attempt, error) {
	var committed *account.Attempt

	err := c.manager.Do(ctx, func(ctx context.Context) error {
		var recordErr error
		committed, recordErr = c.recordOutcome(ctx, outcome)

		return recordErr
	})
	if err != nil {
		return nil, werr.Wrapf(err, "recording the ceremony outcome")
	}

	return committed, nil
}

// Fail commits one attempt's terminal failure, reporting whether THIS call is
// the one that recorded it. It never touches the account projection: an
// account the Hub failed announces nothing under the relay contract, and inventing
// a local transition for it would be signer-side orchestration the
// architecture puts on the Hub.
//
// False means the row was already terminal, so nothing was written and its own
// reason stands. Attempts are monotonic-terminal, and the caller that lost
// that race has nothing left to say: whoever won it has already answered the
// Hub with the reason the row now records.
func (c *Ceremonies) Fail(
	ctx context.Context,
	attemptID ids.AttemptID,
	state account.AttemptState,
	failure account.AttemptFailure,
) (bool, error) {
	var recorded bool

	err := c.manager.Do(ctx, func(ctx context.Context) error {
		var failErr error
		recorded, failErr = c.recordFailure(ctx, attemptID, state, failure)

		return failErr
	})
	if err != nil {
		return false, werr.Wrapf(err, "failing the ceremony attempt")
	}

	return recorded, nil
}

func (c *Ceremonies) recordOutcome(ctx context.Context, outcome Outcome) (*account.Attempt, error) {
	locked, accountClosed, err := c.lockAttemptUnderAccount(ctx, outcome.AttemptID)
	if err != nil {
		return nil, err
	}

	if locked.State.Terminal() {
		// Already terminal. Nothing is written and the caller answers from
		// what the row records, not from the outcome it brought.
		return locked, nil
	}

	if accountClosed {
		return c.failClosedAttempt(ctx, locked)
	}

	stored := outcome.Response.Encode()
	hash := artifact.Hash(stored)
	ended := c.now()

	err = locked.Succeed(stored, hash, ended)
	if err != nil {
		return nil, werr.Wrapf(err, "marking the attempt succeeded")
	}

	err = c.write(ctx, locked)
	if err != nil {
		return nil, err
	}

	err = c.persistMaterial(ctx, outcome.Material, ended)
	if err != nil {
		return nil, err
	}

	err = c.moveEpoch(ctx, locked.AccountID, locked.KeyEpoch, outcome.EpochState, ended)
	if err != nil {
		return nil, err
	}

	// The attempt carries the account, and the account is the join to its
	// vault; naming both here would cost a read the outcome path has no
	// other reason to make.
	subject := audit.AccountSubject(locked.AccountID)
	_, err = c.auditor.Append(ctx, subject, outcome.AuditEvent, hash, ended)
	if err != nil {
		return nil, werr.Wrapf(err, "recording the ceremony outcome audit event")
	}

	return locked.Clone(), nil
}

func (c *Ceremonies) failClosedAttempt(
	ctx context.Context,
	locked *account.Attempt,
) (*account.Attempt, error) {
	ended := c.now()

	err := locked.Fail(account.AttemptFailureSuperseded, ended)
	if err != nil {
		return nil, werr.Wrapf(err, "marking the attempt failed")
	}

	err = c.write(ctx, locked)
	if err != nil {
		return nil, err
	}

	_, err = c.auditor.Append(
		ctx,
		audit.AccountSubject(locked.AccountID),
		audit.EventTypeCeremonyFailed,
		locked.RequestHash,
		ended,
	)
	if err != nil {
		return nil, werr.Wrapf(err, "recording the closed account's failed attempt")
	}

	return locked.Clone(), nil
}

func (c *Ceremonies) persistMaterial(ctx context.Context, material *account.Material, now time.Time) error {
	if material == nil {
		return nil
	}

	material.Persisted(now)

	inserted, err := c.materials.Insert(ctx, material)
	if err != nil {
		return werr.Wrapf(err, "inserting the key material")
	}

	if !inserted {
		err = c.settleStoredMaterial(ctx, material)
		if err != nil {
			return err
		}
	}

	materialSubject := audit.AccountSubject(material.AccountID)
	_, err = c.auditor.Append(ctx, materialSubject, audit.EventTypeMaterialPersisted, material.SealedHash, now)
	if err != nil {
		return werr.Wrapf(err, "recording the persisted material")
	}

	return nil
}

// settleStoredMaterial answers an insert that matched nothing: the epoch holds
// key material already. The same sealed bytes are a repeat of this write; any
// other is a share that must never replace the stored one.
func (c *Ceremonies) settleStoredMaterial(ctx context.Context, material *account.Material) error {
	stored, found, err := c.materials.GetByAccountIDAndKeyEpoch(ctx, material.AccountID, material.KeyEpoch)
	if err != nil {
		return werr.Wrapf(err, "reading the stored key material")
	}

	if found && stored.SameImmutableInput(material) {
		return nil
	}

	return werr.Wrapf(errorz.AccountMaterialConflict, "key material was reused with different immutable input")
}

func (c *Ceremonies) recordFailure(
	ctx context.Context,
	attemptID ids.AttemptID,
	state account.AttemptState,
	failure account.AttemptFailure,
) (bool, error) {
	locked, live, err := c.lockLiveAttempt(ctx, attemptID)
	if err != nil || !live {
		return false, err
	}

	ended := c.now()

	// Terminate is the domain's own mapping from the terminal state to the
	// command that owns its reason and its instant shape, shared with the
	// signing path so the two cannot record one state differently.
	err = locked.Terminate(state, failure, ended)
	if err != nil {
		return false, werr.Wrapf(err, "marking the attempt terminal")
	}

	err = c.write(ctx, locked)
	if err != nil {
		return false, err
	}

	failureSubject := audit.AccountSubject(locked.AccountID)
	_, err = c.auditor.Append(ctx, failureSubject, audit.EventTypeCeremonyFailed, locked.RequestHash, ended)
	if err != nil {
		return false, werr.Wrapf(err, "recording the failed attempt")
	}

	return true, nil
}
