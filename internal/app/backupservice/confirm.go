package backupservice

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"slices"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// confirming is what the judgement of a round's result found: the attested
// round, the list of copies every holder attested, which is the node's
// own, and the holders' attestations the round is stored confirmed with.
type confirming struct {
	round  backup.Round
	listed []artifacts.BackupRef
	result []backup.SignedAttestation
}

// Confirm judges the result of a round a hub relays, every holder's
// attestation, and confirms the round when the result is exactly what the
// node attested itself; it then deletes the older copies the confirmed
// round replaces. A result is never answered. A refusal confirms, deletes
// and records nothing; an error is the node's own failure, never a verdict
// on the frame, and the repeated frame is judged again from the start. No
// refusal or error text quotes the frame's bytes.
//
// A round the node confirmed already is left as it is. Otherwise:
//
//  1. in one consistent read, the stored round, which must be attested
//     (no_start for none and for a started one), and the judgement of
//     taking part a start makes, from the node's own stored state: the
//     round's version is still its current final version (else the round's
//     version moved), it holds a seat there, it is a member and the vault
//     is not marked restored;
//  2. the attestations, each within its bounds and decoded, confirm the
//     round under the node's current final version, the round's id and the
//     hash of the key set the node built itself, each signature under the
//     identity key the version records for its holder; the common list is,
//     seat by seat and hash by hash, the list of the node's own stored
//     attestation, and the node stores every copy it names
//     (attestation_mismatch or copies_missing otherwise). The list need not
//     name every seat that publishes;
//  3. in one unit that locks the vault row first, judge 1 and 2 again and
//     store the round confirmed with the result; delete the copies of the
//     listed seats in older rounds, only those the confirmed round holds a
//     copy of itself; make the round the account's newest confirmed one
//     when no greater round is, with its target; delete the rounds left
//     without a copy; and, when the round made a new target the account's,
//     append one backup_round_confirmed event over the node's own
//     attestation. A result for an older round than the newest confirmed
//     one confirms that round alone and writes no event.
func (r *Rounds) Confirm(ctx context.Context, frame pairing.BackupFrame) (backup.Outcome, error) {
	var none backup.Outcome

	if frame.Class != pairing.BackupClassRoundResult {
		return none, werr.Wrapf(errorz.BackendFailure, "a round result was handed a frame of another class")
	}

	self, err := selfID(ctx, r.signer)
	if err != nil {
		return none, err
	}

	now := r.now().UTC().Truncate(time.Millisecond)

	vaultID, done, err := r.lookAtResult(ctx, frame, self)

	reason, err := refusalOf(err)
	if err != nil {
		return none, err
	}

	if reason != "" {
		return refused(reason), nil
	}

	if done {
		return none, nil
	}

	return r.keepConfirmation(ctx, frame, vaultID, self, now)
}

// lookAtResult reads, in one consistent read, the stored round of the frame
// and judges its result: the round's vault when the node can confirm it,
// done when the node confirmed it already, or the refusal.
func (r *Rounds) lookAtResult(
	ctx context.Context, frame pairing.BackupFrame, self ids.SignerID,
) (ids.VaultID, bool, error) {
	var (
		vaultID ids.VaultID
		done    bool
		judged  error
	)

	err := r.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		round, confirmed, err := r.attestedRound(ctx, frame)
		if confirmed || err != nil {
			done, judged = confirmed, err

			return ownFailure(err)
		}

		memory, err := r.versions.LoadMemory(ctx, round.VaultID)
		if err != nil {
			return werr.Wrapf(err, "reading the vault")
		}

		_, judged = r.judgeResult(ctx, memory, round, frame, self)
		vaultID = round.VaultID

		return ownFailure(judged)
	})
	if err != nil {
		return ids.VaultID{}, false, werr.Wrapf(err, "judging the round's result")
	}

	return vaultID, done, judged
}

// ownFailure is err when it is the node's own failure, and nil when it is a
// refusal or nothing at all.
func ownFailure(err error) error {
	_, own := refusalOf(err)

	return own
}

// attestedRound reads the frame's round, which must be stored attested: a
// round the node does not hold or only started is no_start, and one it
// confirmed already is reported confirmed, with nothing to judge.
func (r *Rounds) attestedRound(ctx context.Context, frame pairing.BackupFrame) (backup.Round, bool, error) {
	var none backup.Round

	round, found, err := r.backups.Round(ctx, frame.AccountID, frame.RoundID)
	if err != nil {
		return none, false, werr.Wrapf(err, "reading the stored round")
	}

	if !found {
		return none, false, refuse(backup.RefusalNoStart)
	}

	switch round.State {
	case backup.RoundStateAttested:
		return round, false, nil
	case backup.RoundStateStarted:
		return none, false, refuse(backup.RefusalNoStart)
	case backup.RoundStateConfirmed:
		return none, true, nil
	default:
		return none, false, werr.Wrapf(errorz.StorageFailure, "a round is stored in a state this build does not know")
	}
}

// judgeResult judges, on memory, whether the node still takes part in the
// attested round, and the frame's attestations against the round: they
// must confirm it under the node's current final version, list exactly the
// copies the node attested, and name only copies the node stores.
func (r *Rounds) judgeResult(
	ctx context.Context, memory vault.Memory, round backup.Round, frame pairing.BackupFrame, self ids.SignerID,
) (confirming, error) {
	var none confirming

	current, err := roundVersion(memory, round, self)
	if err != nil {
		return none, err
	}

	result, attributed, bounded := attestationsOf(frame.Attestations)
	if !bounded {
		return none, refuse(backup.RefusalAttestationMismatch)
	}

	listed, err := artifacts.ConfirmBackupRound(current.Manifest, round.AccountID.UUID(), round.RoundID.UUID(),
		round.KeySet.Hash(), attributed)
	if err != nil {
		// Whoever paired a key with an attestation may be at fault as much
		// as its holder: no blame is assigned by the error's class.
		return none, refuse(backup.RefusalAttestationMismatch)
	}

	own, err := attestedList(round)
	if err != nil {
		return none, err
	}

	if !slices.Equal(listed, own) {
		return none, refuse(backup.RefusalAttestationMismatch)
	}

	err = r.allStored(ctx, round, listed)
	if err != nil {
		return none, err
	}

	return confirming{round: round, listed: listed, result: result}, nil
}

// minResultAttestations is the fewest attestations the contract lets a
// round's result carry: a vault has at least two holders, and every one of
// them attests.
const minResultAttestations = 2

// attestationsOf bounds and decodes the frame's attestations, each with the
// signature and identity key the frame carried beside it, and returns them
// as the result is stored and as the core confirms them. A list outside the
// contract's bounds, minResultAttestations to accessrule.MaxParticipants,
// or any attestation outside its own bounds or that does not decode, is
// false.
func attestationsOf(
	signed []pairing.SignedBackupAttestation,
) ([]backup.SignedAttestation, []artifacts.AttributedBackupAttestation, bool) {
	if len(signed) < minResultAttestations || len(signed) > accessrule.MaxParticipants {
		return nil, nil, false
	}

	result := make([]backup.SignedAttestation, 0, len(signed))
	attributed := make([]artifacts.AttributedBackupAttestation, 0, len(signed))

	for _, pair := range signed {
		if len(pair.Canonical) == 0 || len(pair.Canonical) > backup.MaxAttestationCanonicalBytes ||
			len(pair.IdentitySignature) != ed25519.SignatureSize ||
			len(pair.IdentityPublicKey) != ed25519.PublicKeySize {
			return nil, nil, false
		}

		decoded, err := artifacts.DecodeBackupAttestation(pair.Canonical)
		if err != nil {
			return nil, nil, false
		}

		decoded.IdentitySignature = bytes.Clone(pair.IdentitySignature)

		attributed = append(attributed, artifacts.AttributedBackupAttestation{
			Attestation: decoded, IdentityPublicKey: identity.PublicKey(bytes.Clone(pair.IdentityPublicKey)),
		})
		result = append(result, backup.SignedAttestation{
			Canonical:         bytes.Clone(pair.Canonical),
			IdentitySignature: bytes.Clone(pair.IdentitySignature),
			IdentityPublicKey: bytes.Clone(pair.IdentityPublicKey),
		})
	}

	return result, attributed, true
}

// attestedList is the list of copies of the node's own stored attestation
// of round. A stored attestation that does not decode is the node's own
// storage failure.
func attestedList(round backup.Round) ([]artifacts.BackupRef, error) {
	stored, err := attestationOf(round)
	if err != nil {
		return nil, err
	}

	attestation, err := artifacts.DecodeBackupAttestation(stored.Canonical)
	if err != nil {
		return nil, werr.Wrapf(errorz.StorageFailure, "the node's stored attestation does not decode")
	}

	return attestation.Backups, nil
}

// allStored refuses with copies_missing a list naming a copy the node does
// not store with round, by seat and hash.
func (r *Rounds) allStored(ctx context.Context, round backup.Round, listed []artifacts.BackupRef) error {
	copies, err := r.results.Copies(ctx, round.AccountID, round.RoundID)
	if err != nil {
		return werr.Wrapf(err, "reading the round's copies")
	}

	for _, ref := range listed {
		if !slices.ContainsFunc(copies, func(held backup.Copy) bool {
			return held.Seat == ref.Seat && held.BackupHash == ref.BackupHash
		}) {
			return refuse(backup.RefusalCopiesMissing)
		}
	}

	return nil
}

// keepConfirmation confirms the round in one unit on the vault, after
// judging the result again under the vault's lock. A round confirmed
// meanwhile is left as it is, and a changed judgement refuses with its
// reason; either way nothing is written.
func (r *Rounds) keepConfirmation(
	ctx context.Context, frame pairing.BackupFrame, vaultID ids.VaultID, self ids.SignerID, now time.Time,
) (backup.Outcome, error) {
	var (
		none   backup.Outcome
		reason backup.Refusal
	)

	err := inVaultUnit(ctx, r.manager, r.vaults, r.versions, vaultID,
		func(ctx context.Context, memory vault.Memory) error {
			round, confirmed, err := r.attestedRound(ctx, frame)

			var look confirming
			if !confirmed && err == nil {
				look, err = r.judgeResult(ctx, memory, round, frame, self)
			}

			reason, err = refusalOf(err)
			if confirmed || reason != "" {
				return errDiscard
			}

			if err != nil {
				return err
			}

			return r.storeConfirmation(ctx, look, now)
		})
	if err != nil {
		return none, werr.Wrapf(err, "storing the confirmation")
	}

	if reason != "" {
		return refused(reason), nil
	}

	return none, nil
}

// storeConfirmation writes, in the unit, what a confirmed round changes:
// the round's state and result, the older copies of the listed seats, the
// account's newest confirmed round and target, the rounds left without a
// copy, and the confirmation event of a new target.
func (r *Rounds) storeConfirmation(ctx context.Context, look confirming, now time.Time) error {
	round := look.round

	err := r.results.Confirm(ctx, round.AccountID, round.RoundID, look.result, now)
	if err != nil {
		return werr.Wrapf(err, "confirming the round")
	}

	seats := make([]string, 0, len(look.listed))
	for _, ref := range look.listed {
		seats = append(seats, ref.Seat)
	}

	_, err = r.results.DeleteOlderCopies(ctx, round.AccountID, round.RoundID, seats)
	if err != nil {
		return werr.Wrapf(err, "deleting the copies the round replaces")
	}

	newTarget, err := r.advance(ctx, round, now)
	if err != nil {
		return err
	}

	_, err = r.results.DeleteEmptyRounds(ctx, round.AccountID, round.RoundID)
	if err != nil {
		return werr.Wrapf(err, "deleting the rounds left without a copy")
	}

	if !newTarget {
		return nil
	}

	return r.recordConfirmation(ctx, round, now)
}

// advance makes round the account's newest confirmed round, with its
// target, unless a greater round is confirmed already, and reports whether
// the round made a target the account's that its record did not name.
func (r *Rounds) advance(ctx context.Context, round backup.Round, now time.Time) (bool, error) {
	record, recorded, err := r.backups.Account(ctx, round.AccountID)
	if err != nil {
		return false, werr.Wrapf(err, "reading the account's backup record")
	}

	if !recorded {
		return false, werr.Wrapf(errorz.StorageFailure, "a stored round's account has no backup record")
	}

	stored, confirmed := record.ConfirmedRoundID.Get()
	if confirmed && round.RoundID.Compare(stored) < 0 {
		return false, nil
	}

	target := round.Target().Key()
	known, named := record.ConfirmedTarget.Get()
	record.ConfirmedRoundID = null.From(round.RoundID)
	record.ConfirmedTarget = null.From(target)

	err = r.backups.PutAccount(ctx, record, now)
	if err != nil {
		return false, werr.Wrapf(err, "storing the account's newest confirmed round")
	}

	return !named || known != target, nil
}

// recordConfirmation appends the backup_round_confirmed event over the
// node's own attestation of round: under the account in its vault when the
// node holds the account, under the vault otherwise.
func (r *Rounds) recordConfirmation(ctx context.Context, round backup.Round, now time.Time) error {
	_, held, err := r.accounts.GetByAccountID(ctx, round.AccountID)
	if err != nil {
		return werr.Wrapf(err, "reading the account")
	}

	subject := audit.VaultSubject(round.VaultID)
	if held {
		subject = audit.AccountInVault(round.VaultID, round.AccountID)
	}

	own, err := attestationOf(round)
	if err != nil {
		return err
	}

	payload := artifact.Hash(artifact.Signed{
		Canonical: own.Canonical, IdentitySignature: own.IdentitySignature,
	}.Encode())

	_, err = r.auditor.Append(ctx, subject, audit.EventTypeBackupRoundConfirmed, payload, now)
	if err != nil {
		return werr.Wrapf(err, "recording the round's confirmation")
	}

	return nil
}
