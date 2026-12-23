package vaultservice

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// RejectionSigner signs this node's own rejection of one later version of a
// vault with its identity key. The decision word, the signer and the signing
// domain are the signer's own; the caller names only the version and the
// instant, so nothing reached through it can be an acceptance.
//
// Implemented by internal/infrastructure/keyprotector.SignerCustodian.
type RejectionSigner interface {
	SignOwnVaultRejection(ctx context.Context, vaultHash string, decidedAtUnixMs int64) ([]byte, error)
}

// RejectionStore is the storage the node's own rejections read and write:
// the node's memory of a vault, its invitations and the budget of such
// rejections.
type RejectionStore interface {
	LoadMemory(ctx context.Context, vaultID ids.VaultID) (vault.Memory, error)
	InvitationByHash(ctx context.Context, vaultHash string) (vault.Invitation, bool, error)
	OwnRejectionSlot(ctx context.Context, vaultID ids.VaultID, previous string, now time.Time) (bool, error)
	NewcomerRejectionSlot(ctx context.Context, rejecting ids.VaultID, now time.Time) (bool, error)
	MakeRoomForOwnRejection(ctx context.Context, vaultID ids.VaultID, previous string, now time.Time) (bool, error)
	MakeRoomForNewcomerRejection(ctx context.Context, rejecting ids.VaultID, now time.Time) (bool, error)
	SetNodeRejection(ctx context.Context, inv vault.Invitation) (int64, error)
	MarkExpired(ctx context.Context, vaultID ids.VaultID, vaultHash string, changedAt time.Time) (int64, error)
	SetVersionStatus(
		ctx context.Context,
		vaultID ids.VaultID,
		vaultHash string,
		status vault.VersionStatus,
		cause null.Null[vault.WithdrawalCause],
		entry *artifacts.LineageEntry,
		changedAt time.Time,
	) (int64, error)
}

// DeadlineStore is the deadline sweep's storage: the invitations whose
// deadline came that the node may reject, and the statement that marks
// expired those in the vaults where it signs nothing.
type DeadlineStore interface {
	DueInvitations(ctx context.Context, now time.Time, limit int32) ([]vault.Invitation, error)
	ExpireUnsignable(ctx context.Context, now time.Time, limit int32) (int64, error)
}

// OwnRejections is the one decision on a vault the node takes without its
// managers: it rejects a later version on its own when the version's window
// closed undecided by the node's clock -- while the node held it, or before
// the node first saw it -- or when the hub reports that the client stopped
// the revision.
//
// The hub is not trusted and can send a stop for any version any number of
// times, so this is bounded so that it cannot become a way to have the node
// sign: the node signs only a rejection, only of a version it holds a stored,
// undecided invitation to, only where no decision of its managers or of its
// own binds it, never in a vault marked as restored from a backup (it cannot
// know what it decided before the backup) or in a vault it gave up its seat
// in, and only within a budget: vault.MaxOwnRejectionsPerPredecessor kept
// per vault and previous version and, for a proposal in a joining vault whose
// managers decided nothing, vault.MaxRejectedNewcomerProposals across the
// node. A kept rejection makes room for a new one only once both its deadline
// and the rejection lie vault.OwnRejectionRetention in the past.
//
// Kind: worker-facing surface.
type OwnRejections struct {
	manager   ChainManager
	store     RejectionStore
	deadlines DeadlineStore
	vaults    VaultLocker
	auditor   AuditAppender
	signer    RejectionSigner
	now       func() time.Time
}

// OwnRejectionsParams is NewOwnRejections' argument.
type OwnRejectionsParams struct {
	Manager   ChainManager
	Store     RejectionStore
	Deadlines DeadlineStore
	Vaults    VaultLocker
	Auditor   AuditAppender
	Signer    RejectionSigner
	Now       func() time.Time
}

// NewOwnRejections composes OwnRejections. Every dependency is required.
func NewOwnRejections(p OwnRejectionsParams) (*OwnRejections, error) {
	for _, dependency := range []struct {
		missing bool
		what    string
	}{
		{p.Manager == nil, "the transaction manager"},
		{p.Store == nil, "the rejection store"},
		{p.Deadlines == nil, "the deadline store"},
		{p.Vaults == nil, "the vault store"},
		{p.Auditor == nil, "the audit appender"},
		{p.Signer == nil, "the rejection signer"},
		{p.Now == nil, "the clock"},
	} {
		if dependency.missing {
			return nil, werr.Wrapf(errorz.BackendFailure, "%s is required", dependency.what)
		}
	}

	return &OwnRejections{
		manager: p.Manager, store: p.Store, deadlines: p.Deadlines, vaults: p.Vaults, auditor: p.Auditor,
		signer: p.Signer, now: p.Now,
	}, nil
}

// errNoRejectionSlot ends the unit that was to store a rejection when the
// budget had no room under the vault lock: the unit rolls back, so nothing
// was evicted for a rejection that was not stored, and the signature is
// discarded.
var errNoRejectionSlot = errors.New("the own-rejection budget has no room")

// rejection is what one attempt at an own rejection did: its outcome, and
// whether the invitation left the pending state in it -- rejected, or marked
// expired at its deadline.
type rejection struct {
	handled vault.Handled
	moved   bool
}

// Reject rejects the later version with this hash on the node's own behalf,
// for cause, at the node's clock, and says what it did. The rejection it
// stored, or the decision stored before it, is the outcome's Answer.
//
// In order:
//
//  1. read, under no lock, the invitation and the node's memory of its
//     vault, and refuse early: everything step 3 checks, and the budget,
//     read without taking anything;
//  2. sign the rejection outside any transaction;
//  3. in one unit that locks the vault row first, read the memory again and
//     check again that the invitation is stored, undecided and pending, that
//     an undecided version of sequence 1 or above stands behind it, that no
//     acceptance of this node binds that version, that the vault is neither
//     marked restored nor one this node left, and for the deadline that the
//     deadline has come; then take
//     the slot (MakeRoomForOwnRejection, then for a joining vault whose
//     managers decided nothing MakeRoomForNewcomerRejection), store the
//     rejection on the invitation, withdraw the version for it and append
//     one vault_version_rejected audit event, last.
//
// A signature made for a state that changed in between is discarded: it is
// neither stored nor returned. At the deadline an invitation the node does
// not reject -- no slot, or a state in which it never signs -- is marked
// expired with no decision instead, so it is not due again; after a stop
// nothing changes.
func (o *OwnRejections) Reject(
	ctx context.Context, vaultHash string, cause vault.RejectionCause,
) (vault.Handled, error) {
	done, err := o.rejectAt(ctx, ids.VaultID{}, vaultHash, cause, o.now())
	if err != nil {
		return vault.Handled{}, err
	}

	return done.handled, nil
}

// ExpireSweep rejects, at the deadline, up to limit invitations whose
// deadline has come (vault invitations still pending, outside the vaults
// marked restored and the vaults this node left, received before or after
// their deadline alike)
// and then marks expired, with no decision, up to limit pending invitations
// past their deadline in those vaults, in the same pass. Each invitation is a
// unit of its own: one that fails is left for the next pass, and the others
// go on. It returns how many invitations it moved -- rejected or marked
// expired -- and every failure, joined.
func (o *OwnRejections) ExpireSweep(ctx context.Context, now time.Time, limit int32) (int64, error) {
	due, err := o.dueInvitations(ctx, now, limit)
	if err != nil {
		return 0, err
	}

	var (
		moved    int64
		failures []error
	)

	for _, invitation := range due {
		if ctx.Err() != nil {
			failures = append(failures, werr.Wrap(ctx.Err()))

			break
		}

		done, rejectErr := o.rejectAt(ctx, invitation.VaultID, invitation.VaultHash, vault.RejectionCauseDeadline, now)
		if rejectErr != nil {
			failures = append(failures,
				werr.Wrapf(rejectErr, "rejecting invitation %s at its deadline", invitation.InvitationID))

			continue
		}

		if done.moved {
			moved++
		}
	}

	expired, err := o.expireUnsignable(ctx, now, limit)
	moved += expired

	if err != nil {
		failures = append(failures, err)
	}

	if len(failures) > 0 {
		return moved, werr.Wrap(errors.Join(failures...))
	}

	return moved, nil
}

func (o *OwnRejections) dueInvitations(ctx context.Context, now time.Time, limit int32) ([]vault.Invitation, error) {
	due, err := o.deadlines.DueInvitations(ctx, now, limit)
	if err != nil {
		return nil, werr.Wrapf(err, "listing the invitations whose deadline came")
	}

	return due, nil
}

func (o *OwnRejections) expireUnsignable(ctx context.Context, now time.Time, limit int32) (int64, error) {
	var expired int64

	err := o.manager.DoOutermost(ctx, func(ctx context.Context) error {
		var err error

		expired, err = o.deadlines.ExpireUnsignable(ctx, now, limit)
		if err != nil {
			return werr.Wrap(err)
		}

		return nil
	})
	if err != nil {
		return 0, werr.Wrapf(err, "expiring the invitations the node signs nothing for")
	}

	return expired, nil
}

// rejectAt is Reject at the instant now. vaultID, when set, is the vault the
// caller holds the version to be of: an invitation of another vault is not
// placed.
func (o *OwnRejections) rejectAt(
	ctx context.Context, vaultID ids.VaultID, vaultHash string, cause vault.RejectionCause, now time.Time,
) (rejection, error) {
	if !cause.IsValid() {
		return rejection{}, werr.Wrapf(errorz.BackendFailure, "an own rejection names no cause")
	}

	decidedAt := decisionInstant(now)

	invitation, found, err := o.store.InvitationByHash(ctx, vaultHash)
	if err != nil {
		return rejection{}, werr.Wrapf(err, "reading the invitation to reject")
	}

	if !found || (invitation.VaultID != vaultID && !vaultID.IsZero()) {
		return rejection{handled: vault.DroppedFor(vault.DropReasonUnplaced), moved: false}, nil
	}

	verdict, err := o.firstLook(ctx, invitation.VaultID, vaultHash, cause, decidedAt)
	if err != nil {
		return rejection{}, err
	}

	if verdict.refusal != nil {
		return o.refuse(ctx, invitation.VaultID, vaultHash, cause, verdict, decidedAt)
	}

	signed, err := o.sign(ctx, vaultHash, decidedAt)
	if err != nil {
		return rejection{}, err
	}

	return o.keep(ctx, invitation.VaultID, vaultHash, cause, decidedAt, signed)
}

// refuse ends an own rejection the node does not sign: at the deadline an
// invitation the verdict lets go is marked expired in a unit of its own,
// otherwise nothing is written.
func (o *OwnRejections) refuse(
	ctx context.Context, vaultID ids.VaultID, vaultHash string, cause vault.RejectionCause,
	verdict rejectionVerdict, decidedAt time.Time,
) (rejection, error) {
	if cause == vault.RejectionCauseDeadline && verdict.expirable {
		return o.expire(ctx, vaultID, vaultHash, decidedAt, verdict)
	}

	return rejection{handled: *verdict.refusal, moved: false}, nil
}

// sign has the node's own rejection of the version signed, outside any
// transaction.
func (o *OwnRejections) sign(ctx context.Context, vaultHash string, decidedAt time.Time) ([]byte, error) {
	signed, err := o.signer.SignOwnVaultRejection(ctx, vaultHash, decidedAt.UnixMilli())
	if err != nil {
		return nil, werr.Wrapf(err, "signing the node's own rejection")
	}

	if len(signed) == 0 {
		return nil, werr.Wrapf(errorz.BackendFailure, "the identity custodian returned no rejection")
	}

	return signed, nil
}

// firstLook reads the node's memory of the vault under no lock and judges
// the rejection on it, the budget included, without taking anything.
func (o *OwnRejections) firstLook(
	ctx context.Context, vaultID ids.VaultID, vaultHash string, cause vault.RejectionCause, decidedAt time.Time,
) (rejectionVerdict, error) {
	var verdict rejectionVerdict

	err := o.manager.DoOutermost(ctx, func(ctx context.Context) error {
		memory, err := o.store.LoadMemory(ctx, vaultID)
		if err != nil {
			return werr.Wrapf(err, "reading the vault")
		}

		verdict = judgeRejection(memory, vaultHash, cause, decidedAt)
		if verdict.refusal != nil {
			return nil
		}

		free, err := o.slotFree(ctx, vaultID, verdict, decidedAt)
		if err != nil {
			return err
		}

		if !free {
			verdict = noSlot()
		}

		return nil
	})
	if err != nil {
		return rejectionVerdict{}, werr.Wrapf(err, "judging the node's own rejection")
	}

	return verdict, nil
}

// slotFree reads, taking nothing, whether the budget has room for the
// rejection the verdict allows: among the node's own rejections of the
// previous version, and for a joining vault whose managers decided nothing
// among the newcomer rejections across the node.
func (o *OwnRejections) slotFree(
	ctx context.Context, vaultID ids.VaultID, verdict rejectionVerdict, decidedAt time.Time,
) (bool, error) {
	free, err := o.store.OwnRejectionSlot(ctx, vaultID, verdict.previous, decidedAt)
	if err != nil {
		return false, werr.Wrapf(err, "reading the own-rejection budget")
	}

	if !free || !verdict.newcomer {
		return free, nil
	}

	free, err = o.store.NewcomerRejectionSlot(ctx, vaultID, decidedAt)
	if err != nil {
		return false, werr.Wrapf(err, "reading the newcomer rejection budget")
	}

	return free, nil
}

// keep stores a signed rejection in one unit, after the vault lock and on
// the memory read under it, when everything judged before signing still
// holds and the budget has room. Otherwise the signature is discarded.
//
// It judges again with decidedAt, the instant taken before signing, not a
// fresh one: the instant the rejection itself carries. That is safe because
// every time rule of a rejection only gets stricter with an earlier instant
// -- the deadline must have come, the budget counts back from it -- so what
// passes at decidedAt also passed when it was signed.
func (o *OwnRejections) keep(
	ctx context.Context, vaultID ids.VaultID, vaultHash string, cause vault.RejectionCause, decidedAt time.Time,
	signed []byte,
) (rejection, error) {
	var done rejection

	err := lockedUnit(ctx, o.manager, o.vaults, vaultID, func(ctx context.Context, _ *vault.Vault) error {
		memory, err := o.store.LoadMemory(ctx, vaultID)
		if err != nil {
			return werr.Wrapf(err, "reading the vault under its lock")
		}

		verdict := judgeRejection(memory, vaultHash, cause, decidedAt)
		if verdict.refusal != nil {
			// The vault moved since the node signed: the signature is
			// discarded here, and at the deadline the invitation the node
			// may not reject is marked expired in the same unit.
			done, err = o.markExpired(ctx, vaultID, vaultHash, cause, verdict, decidedAt)

			return err
		}

		done, err = o.storeRejection(ctx, memory, verdict, signed, decidedAt)

		return err
	})

	switch {
	case cause == vault.RejectionCauseDeadline && errors.Is(err, errNoRejectionSlot):
		return o.expire(ctx, vaultID, vaultHash, decidedAt, noSlot())
	case errors.Is(err, errNoRejectionSlot):
		return rejection{handled: *noSlot().refusal, moved: false}, nil
	case err != nil:
		return rejection{}, werr.Wrapf(err, "storing the node's own rejection")
	}

	return done, nil
}

// storeRejection takes the slot and stores the rejection: the rejection on
// the invitation, the version withdrawn for it, and the audit event last.
func (o *OwnRejections) storeRejection(
	ctx context.Context, memory vault.Memory, verdict rejectionVerdict, signed []byte, decidedAt time.Time,
) (rejection, error) {
	vaultID := memory.Vault.VaultID

	err := o.takeSlot(ctx, vaultID, verdict, decidedAt)
	if err != nil {
		return rejection{}, err
	}

	stored := &vault.StoredAcceptance{
		Source: "", ArtifactBytes: signed, ArtifactHash: artifact.Hash(signed), DecidedAt: decidedAt,
	}

	err = o.record(ctx, verdict, stored, decidedAt)
	if err != nil {
		return rejection{}, err
	}

	// A joining vault whose managers decided nothing stays deletable, so the
	// event names no vault: the chain names the node, and its payload is the
	// rejection itself. The test is the one a withdrawal uses (namesNoVault),
	// not the newcomer budget's, which also counts the records the node keeps
	// there.
	subject, payload := audit.VaultSubject(vaultID), verdict.invitation.VaultHash
	if namesNoVault(memory.Vault.State, memory) {
		subject, payload = audit.NoSubject(), stored.ArtifactHash
	}

	_, err = o.auditor.Append(ctx, subject, audit.EventTypeVaultVersionRejected, payload, decidedAt)
	if err != nil {
		return rejection{}, werr.Wrapf(err, "recording the node's own rejection in the audit chain")
	}

	handled := vault.HandledAs(vault.HandlingRejectedByNode)
	handled.Answer = stored

	return rejection{handled: handled, moved: true}, nil
}

// takeSlot makes room for the rejection under the vault lock: among the
// node's own rejections of the previous version, then for a joining vault
// whose managers decided nothing among the newcomer rejections across the
// node, which orders its writers by its own bound lock. No room is
// errNoRejectionSlot.
func (o *OwnRejections) takeSlot(
	ctx context.Context, vaultID ids.VaultID, verdict rejectionVerdict, decidedAt time.Time,
) error {
	room, err := o.store.MakeRoomForOwnRejection(ctx, vaultID, verdict.previous, decidedAt)
	if err != nil {
		return werr.Wrapf(err, "making room for the node's own rejection")
	}

	if room && verdict.newcomer {
		room, err = o.store.MakeRoomForNewcomerRejection(ctx, vaultID, decidedAt)
		if err != nil {
			return werr.Wrapf(err, "making room for the node's own rejection as a newcomer")
		}
	}

	if !room {
		return werr.Wrap(errNoRejectionSlot)
	}

	return nil
}

// record stores the rejection on the invitation and withdraws the version
// for it, with the cause of the node's own rejection, directly: no other
// withdrawal runs.
func (o *OwnRejections) record(
	ctx context.Context, verdict rejectionVerdict, stored *vault.StoredAcceptance, decidedAt time.Time,
) error {
	invitation := verdict.invitation
	invitation.NodeRejection = stored
	invitation.UpdatedAt = decidedAt

	affected, err := o.store.SetNodeRejection(ctx, invitation)
	if err != nil {
		return werr.Wrapf(err, "recording the node's own rejection")
	}

	err = movedOne(affected, "recording the node's own rejection")
	if err != nil {
		return err
	}

	affected, err = o.store.SetVersionStatus(ctx, invitation.VaultID, invitation.VaultHash,
		vault.VersionStatusWithdrawn,
		null.From(vault.WithdrawalCauseOwnRejection), nil, decidedAt)
	if err != nil {
		return werr.Wrapf(err, "withdrawing the version the node rejected")
	}

	return movedOne(affected, "withdrawing the version the node rejected")
}

// expire marks an invitation the node does not reject at its deadline
// expired, with no decision, in one unit after the vault lock, when the
// memory read under it still shows it pending and due. why is the verdict
// the node did not sign on. When the memory under the lock no longer refuses,
// the invitation is marked expired all the same -- nothing was signed, and an
// invitation left pending would be due again -- and the outcome says why:
// no slot when the budget had none, or state_changed when what refused (the
// restore mark, the version's status, an acceptance of this node) changed
// between the first read and the lock. Nothing is signed.
func (o *OwnRejections) expire(
	ctx context.Context, vaultID ids.VaultID, vaultHash string, decidedAt time.Time, why rejectionVerdict,
) (rejection, error) {
	var done rejection

	err := lockedUnit(ctx, o.manager, o.vaults, vaultID, func(ctx context.Context, _ *vault.Vault) error {
		memory, err := o.store.LoadMemory(ctx, vaultID)
		if err != nil {
			return werr.Wrapf(err, "reading the vault under its lock")
		}

		verdict := judgeRejection(memory, vaultHash, vault.RejectionCauseDeadline, decidedAt)
		if verdict.refusal == nil {
			verdict = stillUnsigned(why)
		}

		done, err = o.markExpired(ctx, vaultID, vaultHash, vault.RejectionCauseDeadline, verdict, decidedAt)

		return err
	})
	if err != nil {
		return rejection{}, werr.Wrapf(err, "marking the invitation expired at its deadline")
	}

	return done, nil
}

// markExpired records, at the deadline, that an invitation the verdict lets
// the node not reject expired with no decision. Any other refusal, or a stop,
// writes nothing.
func (o *OwnRejections) markExpired(
	ctx context.Context, vaultID ids.VaultID, vaultHash string, cause vault.RejectionCause,
	verdict rejectionVerdict, decidedAt time.Time,
) (rejection, error) {
	if cause != vault.RejectionCauseDeadline || !verdict.expirable {
		return rejection{handled: *verdict.refusal, moved: false}, nil
	}

	affected, err := o.store.MarkExpired(ctx, vaultID, vaultHash, decidedAt)
	if err != nil {
		return rejection{}, werr.Wrapf(err, "marking the invitation expired")
	}

	err = movedOne(affected, "marking the invitation expired")
	if err != nil {
		return rejection{}, err
	}

	return rejection{handled: *verdict.refusal, moved: true}, nil
}

// rejectionVerdict is what the node's memory says about rejecting one
// version on its own. refusal is set when the node does not sign; expirable
// then says whether, at the deadline, the invitation is marked expired with
// no decision instead. Otherwise invitation, previous and newcomer are what
// the rejection is stored with and which budget it takes.
type rejectionVerdict struct {
	refusal    *vault.Handled
	expirable  bool
	invitation vault.Invitation
	previous   string
	newcomer   bool
}

func refusedRejection(handled vault.Handled, expirable bool) rejectionVerdict {
	var none vault.Invitation

	return rejectionVerdict{refusal: &handled, expirable: expirable, invitation: none, previous: "", newcomer: false}
}

// stillUnsigned is the verdict on an invitation the memory under the lock no
// longer refuses, after the node declined to sign for why: no slot still,
// when the budget had none, else state_changed.
func stillUnsigned(why rejectionVerdict) rejectionVerdict {
	if why.refusal != nil && why.refusal.Handling == vault.HandlingNoRejectionSlot {
		return noSlot()
	}

	return refusedRejection(refusedFor(vault.ReasonStateChanged), true)
}

// noSlot is the verdict of a rejection the budget has no room for. At the
// deadline the invitation is marked expired; after a stop it stays pending.
func noSlot() rejectionVerdict {
	return refusedRejection(vault.HandledAs(vault.HandlingNoRejectionSlot), true)
}

// judgeRejection judges, on the node's memory of a vault, whether the node
// may reject the version with this hash on its own for cause at the
// instant decidedAt. It does not read the budget.
//
// The node never signs for: a version with no stored invitation, or with an
// invitation of another vault; an invitation its managers or the node itself
// decided (answered with the stored decision), or one marked expired; at the
// deadline, an invitation whose
// deadline has not come; a vault this node gave up its seat in or a vault
// marked restored; a version not stored exactly once as pending at sequence
// 1 or above (a first version, a removal offer, an expired, withdrawn or
// final version); a version an acceptance of this node binds (one known only
// by its hash, or the managers' removal record).
func judgeRejection(
	memory vault.Memory, vaultHash string, cause vault.RejectionCause, decidedAt time.Time,
) rejectionVerdict {
	invitation, refusal := judgeInvitation(memory, vaultHash, cause, decidedAt)
	if refusal != nil {
		return *refusal
	}

	version, stored := storedVersion(memory, vaultHash)

	switch {
	case !stored || version.Sequence < 1 || version.Status != vault.VersionStatusPending:
		return refusedRejection(refusedFor(vault.ReasonNotPending), true)
	case boundByOwnAcceptance(memory, vaultHash):
		return refusedRejection(refusedFor(vault.ReasonOwnAcceptance), true)
	}

	return rejectionVerdict{
		refusal: nil, expirable: false, invitation: invitation, previous: version.PreviousVaultHash,
		newcomer: undecidedJoining(memory),
	}
}

// judgeInvitation is the invitation the node may reject on its own, or the
// verdict that refuses it: the invitation first, then its deadline and the
// vault.
func judgeInvitation(
	memory vault.Memory, vaultHash string, cause vault.RejectionCause, decidedAt time.Time,
) (vault.Invitation, *rejectionVerdict) {
	invitation, ok := onlyInvitation(memory, vaultHash)

	var verdict rejectionVerdict

	switch {
	case memory.Vault == nil || !ok:
		verdict = refusedRejection(vault.DroppedFor(vault.DropReasonUnplaced), false)
	case invitation.Latest() != nil:
		answered := vault.HandledAs(vault.HandlingAnsweredStored)
		answered.Answer = invitation.Latest()
		verdict = refusedRejection(answered, false)
	case invitation.State != vault.InvitationStatePending || invitation.ExpiredAt.Valid:
		verdict = refusedRejection(refusedFor(vault.ReasonDeadlinePassed), false)
	default:
		return invitation, judgeDeadlineAndVault(memory, invitation, cause, decidedAt)
	}

	return invitation, &verdict
}

// judgeDeadlineAndVault refuses an own rejection of a pending invitation at
// a deadline that has not come, or in a vault this node left or that is
// marked restored.
func judgeDeadlineAndVault(
	memory vault.Memory, invitation vault.Invitation, cause vault.RejectionCause, decidedAt time.Time,
) *rejectionVerdict {
	var verdict rejectionVerdict

	switch {
	case cause == vault.RejectionCauseDeadline && invitation.ExpiresAt.After(decidedAt):
		verdict = refusedRejection(refusedFor(vault.ReasonNotDue), false)
	case leftVault(memory):
		verdict = refusedRejection(refusedFor(vault.ReasonMembershipReplaced), true)
	case memory.Vault.RestoredFromBackup:
		verdict = refusedRejection(refusedFor(vault.ReasonRestoredFromBackup), true)
	default:
		return nil
	}

	return &verdict
}

// onlyInvitation is the invitation stored for the version, when the memory
// holds exactly one.
func onlyInvitation(memory vault.Memory, vaultHash string) (vault.Invitation, bool) {
	var (
		found   vault.Invitation
		matches int
	)

	for _, invitation := range memory.Invitations {
		if invitation.VaultHash == vaultHash {
			found = invitation
			matches++
		}
	}

	return found, matches == 1
}

// boundByOwnAcceptance reports whether an acceptance of this node binds the
// version outside its invitation: one it knows only by the version's hash,
// or the managers' removal record naming it.
func boundByOwnAcceptance(memory vault.Memory, vaultHash string) bool {
	if _, known := hashOnlyFor(memory, vaultHash); known {
		return true
	}

	for _, removal := range memory.Removals {
		if removal.RemovingVaultHash == vaultHash {
			return true
		}
	}

	return false
}

// undecidedJoining reports whether the vault is one this node is joining and
// whose managers decided nothing -- no decision on any invitation, no removal
// record, no acceptance known only by hash -- the vaults whose proposals the
// node-wide newcomer budget counts, and which nothing that cannot be deleted
// may name.
func undecidedJoining(memory vault.Memory) bool {
	return len(memory.HashOnly) == 0 && len(memory.Removals) == 0 &&
		memory.Vault.State == vault.StateJoining && !memory.HasManagerDecision()
}
