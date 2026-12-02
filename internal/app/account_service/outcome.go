package account_service

import (
	"context"
	"fmt"
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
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
		return nil, fmt.Errorf("recording the ceremony outcome: %w", err)
	}

	return committed, nil
}

// Fail commits one attempt's terminal failure, reporting whether THIS call is
// the one that recorded it. It never touches the account projection: an
// account the Hub failed announces nothing under the V1 contract, and inventing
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
	code string,
) (bool, error) {
	var recorded bool

	err := c.manager.Do(ctx, func(ctx context.Context) error {
		var failErr error
		recorded, failErr = c.recordFailure(ctx, attemptID, state, code)

		return failErr
	})
	if err != nil {
		return false, fmt.Errorf("failing the ceremony attempt: %w", err)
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
	ended := c.now().UTC()

	err = locked.Succeed(stored, hash, ended)
	if err != nil {
		return nil, fmt.Errorf("marking the attempt succeeded: %w", err)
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
		return nil, fmt.Errorf("recording the ceremony outcome audit event: %w", err)
	}

	return locked.Clone(), nil
}

func (c *Ceremonies) failClosedAttempt(
	ctx context.Context,
	locked *account.Attempt,
) (*account.Attempt, error) {
	ended := c.now().UTC()

	err := locked.Fail(account.ReasonAccountClosed, ended)
	if err != nil {
		return nil, fmt.Errorf("marking the attempt failed: %w", err)
	}

	err = c.write(ctx, locked)
	if err != nil {
		return nil, err
	}

	_, err = c.auditor.Append(
		ctx,
		audit.AccountSubject(locked.AccountID),
		audit.EventCeremonyFailed,
		locked.RequestHash,
		ended,
	)
	if err != nil {
		return nil, fmt.Errorf("recording the closed account's failed attempt: %w", err)
	}

	return locked.Clone(), nil
}

func (c *Ceremonies) persistMaterial(ctx context.Context, material *account.Material, now time.Time) error {
	if material == nil {
		return nil
	}

	material.CreatedAt = now
	material.UpdatedAt = now

	_, err := c.materials.Insert(ctx, material)
	if err != nil {
		return fmt.Errorf("inserting the key material: %w", err)
	}

	materialSubject := audit.AccountSubject(material.AccountID)
	_, err = c.auditor.Append(ctx, materialSubject, audit.EventMaterialPersisted, material.SealedHash, now)
	if err != nil {
		return fmt.Errorf("recording the persisted material: %w", err)
	}

	return nil
}

func (c *Ceremonies) recordFailure(
	ctx context.Context,
	attemptID ids.AttemptID,
	state account.AttemptState,
	code string,
) (bool, error) {
	locked, err := c.lockLiveAttempt(ctx, attemptID)
	if err != nil || locked == nil {
		return false, err
	}

	ended := c.now().UTC()

	// Terminate is the domain's own mapping from the terminal state to the
	// command that owns its reason and its instant shape, shared with the
	// signing path so the two cannot record one state differently.
	err = locked.Terminate(state, code, ended)
	if err != nil {
		return false, fmt.Errorf("marking the attempt terminal: %w", err)
	}

	err = c.write(ctx, locked)
	if err != nil {
		return false, err
	}

	failureSubject := audit.AccountSubject(locked.AccountID)
	_, err = c.auditor.Append(ctx, failureSubject, audit.EventCeremonyFailed, locked.RequestHash, ended)
	if err != nil {
		return false, fmt.Errorf("recording the failed attempt: %w", err)
	}

	return true, nil
}
