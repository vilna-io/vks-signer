package backupservice

import (
	"context"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// recordMismatches records, in one unit on the vault, each copy that still
// contradicts its seat's pin under the vault's lock: the first one of a
// seat marks the pin and appends one backup_share_mismatch_recorded event
// over the copy; a later one records nothing.
//
// Under the lock only the verdict is judged again, not whether the node
// still takes part in the round: the evidence is a contradiction its holder
// signed, which stays true whatever the vault does next, and it is recorded
// once per seat.
func (r *Rounds) recordMismatches(ctx context.Context, look verifying, contradicting []copied, now time.Time) error {
	subject := audit.VaultSubject(look.round.VaultID)
	if look.held {
		subject = audit.AccountInVault(look.round.VaultID, look.round.AccountID)
	}

	err := inVaultUnit(ctx, r.manager, r.vaults, r.versions, look.round.VaultID,
		func(ctx context.Context, _ vault.Memory) error {
			pins, err := r.copies.Pins(ctx, look.round.AccountID)
			if err != nil {
				return werr.Wrapf(err, "reading the seats' pins")
			}

			for _, contradiction := range contradicting {
				err = r.recordMismatch(ctx, look.round.AccountID, subject, pins, contradiction, now)
				if err != nil {
					return err
				}
			}

			return nil
		})
	if err != nil {
		return werr.Wrapf(err, "recording copies that contradict their seats' pins")
	}

	return nil
}

// recordMismatch records one copy that contradicts its seat's pin, read
// under the vault's lock: the first one of a seat marks the pin and appends
// one backup_share_mismatch_recorded event over the copy; a later one, or a
// copy that no longer contradicts the pin, records nothing.
func (r *Rounds) recordMismatch(
	ctx context.Context, accountID ids.AccountID, subject audit.Subject, pins []backup.Pin, contradiction copied,
	now time.Time,
) error {
	if !contradictsPin(pins, contradiction.backup) {
		return nil
	}

	marked, err := r.copies.MarkPinMismatch(ctx, accountID, contradiction.backup.Seat, now)
	if err != nil {
		return werr.Wrapf(err, "recording the copy that contradicts its seat's pin")
	}

	if !marked {
		return nil
	}

	payload := artifact.Hash(artifact.Signed{
		Canonical:         contradiction.signed.Canonical,
		IdentitySignature: contradiction.signed.IdentitySignature,
	}.Encode())

	_, err = r.auditor.Append(ctx, subject, audit.EventTypeBackupShareMismatchRecorded, payload, now)
	if err != nil {
		return werr.Wrapf(err, "recording the mismatch's evidence")
	}

	return nil
}
