package backupservice

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// started is what the first judgement of a round start found: the vault
// and its current final version, the account certificate the round runs
// under, the key set the node built, the other holders' admitted
// announcements and, when the node publishes a copy, the seat and the share
// it publishes.
type started struct {
	vaultID         ids.VaultID
	current         vault.Version
	certificateHash string
	certificateFile []byte
	set             *artifacts.RecoveryKeySet
	others          []announced
	publish         publishing
	// own is the node's signed copy, once it made one.
	own *backup.Signed
}

// announced is one holder's recovery key as the frame carried it, decoded
// and verified in the key set, with the signed pair it came in.
type announced struct {
	key    *artifacts.RecoveryKey
	signed backup.Signed
}

// publishing is the seat the node publishes a copy of its share for, and
// the sealed share itself; a nil material publishes nothing.
type publishing struct {
	seat     string
	material *account.Material
}

// admission is what the unit stores for a round it admits: the account's
// backup record, the announcements it records and the node's copy.
type admission struct {
	record backup.AccountRounds
	rows   []backup.SeenKey
	own    *backup.Signed
}

// refusal is a judgement that the node takes no part in a round start, with
// its reason. It carries the reason alone, never a byte of the frame, and
// ends the judgement as an error so that a refused unit rolls back.
type refusal struct {
	reason backup.Refusal
}

func (r refusal) Error() string { return "the backup frame is refused: " + string(r.reason) }

func refuse(reason backup.Refusal) error { return refusal{reason: reason} }

// refusalOf splits err into the refusal it is, or the node's own failure.
func refusalOf(err error) (backup.Refusal, error) {
	judged, isRefusal := errors.AsType[refusal](err)
	if isRefusal {
		return judged.reason, nil
	}

	return "", err
}

// Start takes the node's part in the start of a backup round a hub sent, and
// returns the node's signed copy of its own share to answer with: nil when
// the node takes part without publishing one (it does not hold the account,
// or not its seat's active share), refused with the reason when it takes no
// part. A refusal stores nothing except the evidence of a conflicting
// recovery key announcement. An error is the node's own failure, never a
// verdict on the frame; no error text quotes the frame's bytes.
//
// A frame that carries a certificate above key epoch 0 other than the active
// certificate of the node's active account row is first handed to the
// switch of the account, in a unit of the switch's own, committed before
// the round is judged: the node may stand on that certificate afterwards,
// keep it as history, or stay where it was. The round is then judged from
// the start against the account row the switch's unit left, whatever the
// switch answered; only its failure ends the start. A node that holds the
// account takes part only under its own active certificate.
//
// A round the node stored already is answered with its stored copy and
// nothing is recomputed. Otherwise:
//
//  1. in one consistent read, judge the frame: the node's current final
//     version under the frame's hash, its seat and membership, the round id,
//     the account certificate and the limit of unconfirmed rounds under it,
//     the key set it builds itself, its own entry and every other holder's
//     announcement against the newest the node saw from it;
//  2. outside any unit, when it publishes: open its share (the custody
//     gate), encrypt it to the set (the library gate), zero it and sign the
//     copy (the identity gate);
//  3. in one unit that locks the vault row first, judge again, the account
//     certificate included, and store the round with the announcements it
//     admitted. A changed judgement discards the copy and refuses with the
//     new reason.
func (r *Rounds) Start(ctx context.Context, frame pairing.BackupFrame) (backup.Outcome, error) {
	var none backup.Outcome

	if frame.Class != pairing.BackupClassRoundStart {
		return none, werr.Wrapf(errorz.BackendFailure, "a round start was handed a frame of another class")
	}

	self, err := selfIdentity(ctx, r.signer)
	if err != nil {
		return none, err
	}

	err = r.switchFirst(ctx, frame)
	if err != nil {
		return none, err
	}

	now := r.now().UTC().Truncate(time.Millisecond)

	look, stored, err := r.firstLook(ctx, frame, self, now)
	if stored != nil {
		return backup.Outcome{Answer: stored.OwnCopy, Refused: false, Reason: ""}, nil
	}

	reason, err := refusalOf(err)
	if err != nil {
		return none, err
	}

	if reason != "" {
		return refused(reason), nil
	}

	return r.takePart(ctx, frame, self, look, now)
}

// switchFirst hands the frame's certificate to the switch of the account
// when it may be a later state of the account for the node: a certificate
// above key epoch 0, which never reaches the switch at key epoch 0, that is
// not the active certificate of an active account row the node holds. A
// certificate that does not decode is left to the judgement, which refuses
// it.
//
// The switch's outcome is not read. The round is judged against the
// account row as the switch's unit left it: a node the certificate moved
// takes part under it, and a node it left where it stood is refused or
// judged as a holder without the account, as it would be without the call.
// So an outcome the node cannot place changes nothing it attests. Only a
// failure of the switch, the node's own, ends the start.
//
// It runs before the stored round is read, so a repeated start reaches the
// switch again: a repeated start is how a node that could not take the
// certificate the first time takes it. A node that stands on the
// certificate pays one consistent read; otherwise the switch verifies the
// certificate at most three times (as a successor, it and its predecessor;
// as history, once on its own and twice against a predecessor the history
// holds), and a node without an account row verifies it once more for the
// round. All of it runs on the backup strand, one frame of its queue at a
// time.
func (r *Rounds) switchFirst(ctx context.Context, frame pairing.BackupFrame) error {
	if frame.Certificate == nil {
		return nil
	}

	certificate, err := artifacts.DecodeAccountCertificate(frame.Certificate.Canonical)
	if err != nil || certificate.KeyEpoch == 0 {
		return nil //nolint:nilerr // a frame's bytes are judged with the round, never an error of the node's.
	}

	current, err := r.standsOn(ctx, frame.AccountID, certificate.Hash())
	if err != nil || current {
		return err
	}

	_, err = r.switches.Take(ctx, frame.AccountID, *frame.Certificate)
	if err != nil {
		return werr.Wrapf(err, "taking the round's certificate through the switch")
	}

	return nil
}

// standsOn reports whether the node holds the account active on the
// certificate of hash.
func (r *Rounds) standsOn(ctx context.Context, accountID ids.AccountID, hash string) (bool, error) {
	var current bool

	err := r.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		held, found, err := r.accounts.GetByAccountID(ctx, accountID)
		if err != nil {
			return werr.Wrapf(err, "reading the account")
		}

		if !found {
			return nil
		}

		activeHash, active := held.ActiveCertificateHash.Get()
		current = held.State == account.StateActive && active && account.PrefixedHash(activeHash) == hash

		return nil
	})
	if err != nil {
		return false, werr.Wrapf(err, "reading the account the round names")
	}

	return current, nil
}

// takePart makes the node's copy when it publishes one and stores the
// round.
func (r *Rounds) takePart(
	ctx context.Context, frame pairing.BackupFrame, self domainsigner.Identity, look started, now time.Time,
) (backup.Outcome, error) {
	if look.publish.material == nil {
		return r.keep(ctx, frame, self, look, now)
	}

	own, err := r.ownCopy(ctx, frame, self, look, now)

	reason, err := refusalOf(err)
	if err != nil {
		return backup.Outcome{Answer: nil, Refused: false, Reason: ""}, err
	}

	if reason != "" {
		return refused(reason), nil
	}

	look.own = own

	return r.keep(ctx, frame, self, look, now)
}

func refused(reason backup.Refusal) backup.Outcome {
	return backup.Outcome{Answer: nil, Refused: true, Reason: reason}
}

// firstLook reads, in one consistent read, the stored round of the frame,
// or else judges the frame. A judgement refused for a conflicting
// announcement records the evidence in a unit of its own after the read.
func (r *Rounds) firstLook(
	ctx context.Context, frame pairing.BackupFrame, self domainsigner.Identity, now time.Time,
) (started, *backup.Round, error) {
	var (
		look      started
		stored    *backup.Round
		conflicts []announced
		judged    error
	)

	err := r.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		round, found, err := r.backups.Round(ctx, frame.AccountID, frame.RoundID)
		if err != nil {
			return werr.Wrapf(err, "reading the stored round")
		}

		if found {
			stored = &round

			return nil
		}

		look, conflicts, judged = r.judge(ctx, frame, self, now)

		_, ownErr := refusalOf(judged)

		return ownErr
	})
	if err != nil {
		return started{}, nil, werr.Wrapf(err, "judging the round start")
	}

	if len(conflicts) > 0 {
		err = r.recordConflicts(ctx, look.vaultID, conflicts, now)
		if err != nil {
			return started{}, nil, err
		}
	}

	return look, stored, judged
}

// keep stores the round in one unit on the vault, after judging the frame
// again under the vault's lock, and answers the node's own copy. A round
// stored meanwhile is answered with its stored copy, and a changed
// judgement refuses with its reason; either way the prepared copy is
// discarded.
func (r *Rounds) keep(
	ctx context.Context, frame pairing.BackupFrame, self domainsigner.Identity, look started, now time.Time,
) (backup.Outcome, error) {
	var (
		answer = look.own
		reason backup.Refusal
	)

	err := inVaultUnit(ctx, r.manager, r.vaults, r.versions, look.vaultID,
		func(ctx context.Context, memory vault.Memory) error {
			stored, found, err := r.backups.Round(ctx, frame.AccountID, frame.RoundID)
			if err != nil {
				return werr.Wrapf(err, "reading the stored round")
			}

			if found {
				answer = stored.OwnCopy

				return errDiscard
			}

			reason, err = refusalOf(r.store(ctx, memory, frame, self, look, now))
			if reason != "" {
				return errDiscard
			}

			return err
		})
	if err != nil {
		return backup.Outcome{Answer: nil, Refused: false, Reason: ""}, werr.Wrapf(err, "storing the round")
	}

	if reason != "" {
		return refused(reason), nil
	}

	return backup.Outcome{Answer: answer, Refused: false, Reason: ""}, nil
}

// store judges the frame again on memory, read under the vault's lock, and
// stores the round. A refusal is returned as a refusal error.
func (r *Rounds) store(
	ctx context.Context, memory vault.Memory, frame pairing.BackupFrame, self domainsigner.Identity,
	look started, now time.Time,
) error {
	if memory.Vault == nil || memory.Vault.VaultID != look.vaultID {
		return refuse(backup.RefusalNotCurrentVersion)
	}

	_, err := r.admitted(ctx, memory, frame, self.SignerID, now)
	if err != nil {
		return err
	}

	err = r.startCertificateStill(ctx, frame.AccountID, look)
	if err != nil {
		return err
	}

	err = r.underRoundLimit(ctx, frame.AccountID, look.current.VaultHash, look.certificateHash)
	if err != nil {
		return err
	}

	err = r.ownEntryIsNewest(ctx, look.vaultID, look.set, self.SignerID)
	if err != nil {
		return err
	}

	rows, _, err := r.replays(ctx, look.vaultID, look.others, now)
	if err != nil {
		return err
	}

	record, recorded, err := r.backups.Account(ctx, frame.AccountID)
	if err != nil {
		return werr.Wrapf(err, "reading the account's backup record")
	}

	if !recorded {
		record = backup.AccountRounds{
			AccountID: frame.AccountID, VaultID: look.vaultID, GreatestRoundID: frame.RoundID,
			ConfirmedRoundID: null.Null[ids.RoundID]{}, ConfirmedTarget: null.Null[string]{},
		}
	}

	record.GreatestRoundID = frame.RoundID

	return r.write(ctx, frame, look, admission{record: record, rows: rows, own: look.own}, now)
}

// startCertificateStill judges again, under the vault's lock, the account
// certificate the first look judged. The first look kept no certificate
// file exactly when it found the account held; an account it held and the
// unit no longer finds moved as well.
func (r *Rounds) startCertificateStill(ctx context.Context, accountID ids.AccountID, look started) error {
	held, err := r.certificateStill(ctx, accountID, look.vaultID, look.certificateHash)
	if err != nil {
		return err
	}

	if !held && look.certificateFile == nil {
		return refuse(backup.RefusalCertificateMoved)
	}

	return nil
}

// write stores what store admitted, in its unit: the account's started round
// goes, the account's record takes the round id, the round is inserted
// started with its key set and the node's copy, and every admitted
// announcement is recorded. The statements' own rules, which the judgement
// keeps, map to the refusal they stand for.
func (r *Rounds) write(
	ctx context.Context, frame pairing.BackupFrame, look started, admit admission, now time.Time,
) error {
	_, err := r.backups.DeleteStarted(ctx, frame.AccountID)
	if err != nil {
		return werr.Wrapf(err, "deleting the account's unattested round")
	}

	err = r.backups.PutAccount(ctx, admit.record, now)
	if err != nil {
		return statementRefusal(err, "storing the account's backup record")
	}

	err = r.backups.InsertRound(ctx, backup.Round{
		AccountID:       frame.AccountID,
		RoundID:         frame.RoundID,
		VaultID:         look.vaultID,
		VaultHash:       look.current.VaultHash,
		KeySet:          *look.set,
		CertificateHash: look.certificateHash,
		CertificateFile: look.certificateFile,
		State:           backup.RoundStateStarted,
		OwnCopy:         admit.own,
		Attestation:     nil,
		Result:          nil,
		StartedAt:       now,
		AttestedAt:      null.Null[time.Time]{},
		ConfirmedAt:     null.Null[time.Time]{},
	})
	if err != nil {
		return statementRefusal(err, "storing the round")
	}

	for _, row := range admit.rows {
		err = r.keys.PutSeen(ctx, row, now)
		if err != nil {
			return statementRefusal(err, "recording a holder's announcement")
		}
	}

	return nil
}

// statementRefusal turns a statement's own rule, which the judgement under
// the lock keeps, into the refusal it stands for; any other error stays the
// node's own failure.
func statementRefusal(err error, what string) error {
	switch {
	case errors.Is(err, backup.ErrAccountInAnotherVault):
		return refuse(backup.RefusalAccountUnknown)
	case errors.Is(err, backup.ErrVaultJoining):
		return refuse(backup.RefusalNotCurrentVersion)
	case errors.Is(err, backup.ErrLowerIssue):
		return refuse(backup.RefusalReplayedKey)
	default:
		return werr.Wrapf(err, "%s", what)
	}
}
