package vaultservice

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// RevokeInvitation commits the managers' revocation of their acceptance of a
// later version and answers with the invitation as their list now shows it.
// Owners only.
//
// An acceptance is never taken back: the revocation is this node's signed
// rejection of the version, stored beside the acceptance, which stays as it
// was signed. The version is then withdrawn for the node. If every
// participant did accept the version after all, a participant that never
// sees the rejection can still make it final while this node does not, so
// the revocation is allowed only on what the node stored itself
// (judgeRevocation). The expiry notice it needs is the hub's assertion that
// the version expired short of an acceptance by every participant, kept as
// received; the safety does not rest on it. It rests on the waiting period,
// counted on the node's own clock from the deadline the version itself
// carries, and on the managers' confirmation that a participant did not
// accept.
//
// A repeated revocation follows the rule a repeated acceptance does
// (judgeLater): the request's own requirement, participants_checked, is
// checked on every request, a repeat included; the stored revocation is then
// the answer.
//
// It follows the order of every decision of this signer (decideLater): a
// first look that answers a refusal before a signature is spent, the
// rejection signed outside any transaction, and one transaction that locks
// the vault row first, reads the memory again and judges again at a fresh
// instant from the clock before it stores the revocation and its audit event
// together. A signature made for a state that no longer holds is discarded:
// never stored, never sent. The hub receives the stored revocation as the
// answer to its next invitation of the version (vault.Invitation.Latest),
// never from this process.
func (s *Service) RevokeInvitation(
	ctx context.Context, principal auth.Principal, dto RevokeDTO,
) (InvitationResp, error) {
	request := revocationRequest{
		invitationID: ids.InvitationID(dto.InvitationID), participantsChecked: dto.ParticipantsChecked,
	}
	signedAt := decisionInstant(s.now())

	first, err := s.judgeRevocationUnlocked(ctx, principal, request, signedAt)
	if err != nil {
		return InvitationResp{}, err
	}

	if first.settled {
		return s.decidedLater(ctx, request.invitationID)
	}

	proposed := proposedDecision{
		VaultID: first.invitation.VaultID, VaultHash: first.invitation.VaultHash,
		Decision: vault.DecisionRejected, DecidedAt: signedAt,
	}

	signedBytes, err := s.sign(ctx, proposed, artifacts.DecisionRejected)
	if err != nil {
		return InvitationResp{}, err
	}

	var resp InvitationResp

	err = s.manager.Do(ctx, func(ctx context.Context) error {
		var commitErr error

		resp, commitErr = s.commitRevocationIn(ctx, principal, request, proposed,
			storedAcceptance(proposed, signedBytes))

		return commitErr
	})
	if err != nil {
		return InvitationResp{}, werr.Wrapf(err, "recording the revocation of the acceptance")
	}

	return resp, nil
}

// revocationRequest is one revocation the managers asked for: which
// invitation, and whether they confirmed that a participant did not accept
// the version and will not.
type revocationRequest struct {
	invitationID        ids.InvitationID
	participantsChecked bool
}

// revocationJudgement is what the node's memory says about a revocation:
// stored already (settled), or open, with the invitation it is about.
type revocationJudgement struct {
	settled    bool
	invitation vault.Invitation
}

// judgeRevocationUnlocked authorizes the caller and judges the revocation on
// the memory as it stands, before anything is signed. A vault marked as
// restored from a backup revokes nothing, the first version included; the
// invitation to a vault's first version is never revoked: it is refused
// here.
func (s *Service) judgeRevocationUnlocked(
	ctx context.Context, principal auth.Principal, request revocationRequest, now time.Time,
) (revocationJudgement, error) {
	var judged revocationJudgement

	err := s.manager.Do(ctx, func(ctx context.Context) error {
		var judgeErr error

		judged, judgeErr = s.judgeRevocationIn(ctx, principal, request, now)

		return judgeErr
	})
	if err != nil {
		return revocationJudgement{}, werr.Wrapf(err, "judging the revocation")
	}

	return judged, nil
}

// judgeRevocationIn is judgeRevocationUnlocked inside its transaction.
func (s *Service) judgeRevocationIn(
	ctx context.Context, principal auth.Principal, request revocationRequest, now time.Time,
) (revocationJudgement, error) {
	var none revocationJudgement

	_, err := s.authorize(ctx, principal)
	if err != nil {
		return none, err
	}

	invitation, found, err := s.invitations.GetInvitation(ctx, request.invitationID)
	if err != nil {
		return none, werr.Wrapf(err, "reading the invitation to revoke")
	}

	if !found {
		return none, werr.Wrapf(errorz.InvitationNotFound, "this signer has no invitation with that identifier")
	}

	memory, err := s.invitations.LoadMemory(ctx, invitation.VaultID)
	if err != nil {
		return none, werr.Wrapf(err, "reading the vault of the invitation")
	}

	// The seat first, then the restore mark, in the order every decision of
	// this signer refuses them (judgeVaultDecides); the seat's refusal is the
	// revocation's own word for a version this node can no longer revoke.
	switch {
	case leftVault(memory):
		return none, revocationRefused(vault.RevocationRefusalWithdrawn, "this signer gave up its seat in the vault")
	case memory.Vault != nil && memory.Vault.RestoredFromBackup:
		return none, werr.Wrapf(errorz.VaultRestoredFromBackup, "this signer was restored from a backup")
	case invitation.Kind == vault.InvitationKindVault:
		return none, firstVersionRevocation(invitation)
	}

	return judgeRevocation(memory, request, now)
}

// commitRevocationIn is the revocation's transaction: authorize, lock the
// vault row, read the memory and judge again at a fresh instant, store what
// is still open with its audit event, and read the answer.
func (s *Service) commitRevocationIn(
	ctx context.Context, principal auth.Principal, request revocationRequest,
	proposed proposedDecision, stored *vault.StoredAcceptance,
) (InvitationResp, error) {
	actor, err := s.authorize(ctx, principal)
	if err != nil {
		return InvitationResp{}, err
	}

	_, present, err := s.repo.GetLockByVaultID(ctx, proposed.VaultID)
	if err != nil {
		return InvitationResp{}, werr.Wrapf(err, "locking the vault")
	}

	if !present {
		return InvitationResp{}, werr.Wrapf(errorz.InvitationNotFound,
			"this signer has no invitation with that identifier")
	}

	memory, err := s.invitations.LoadMemory(ctx, proposed.VaultID)
	if err != nil {
		return InvitationResp{}, werr.Wrapf(err, "reading the vault under its lock")
	}

	now := decisionInstant(s.now())

	judged, err := judgeRevocation(memory, request, now)
	if err != nil {
		return InvitationResp{}, err
	}

	if !judged.settled {
		err = s.storeRevocation(ctx, judged.invitation, proposed, stored, actor, now)
		if err != nil {
			return InvitationResp{}, err
		}
	}

	item, err := s.lookupInvitation(ctx, request.invitationID, null.From(vault.InvitationKindReplacement),
		null.Null[ids.SignerID]{})
	if err != nil {
		return InvitationResp{}, err
	}

	return InvitationResp{Item: item}, nil
}

// storeRevocation writes the revocation judged open under the lock on the
// invitation and its audit event, named by the revocation's hash. Nothing
// else is written: the managers' acceptance stays as it was signed, and the
// version is withdrawn for the node by the revocation alone.
func (s *Service) storeRevocation(
	ctx context.Context, invitation vault.Invitation, proposed proposedDecision,
	stored *vault.StoredAcceptance, actor audit.Actor, now time.Time,
) error {
	if invitation.VaultHash != proposed.VaultHash || invitation.VaultID != proposed.VaultID {
		return werr.Wrapf(errorz.BackendFailure, "the invitation names another version than the one signed")
	}

	invitation.Revocation = stored
	invitation.UpdatedAt = now

	affected, err := s.invitations.SetRevocation(ctx, invitation)
	if err != nil {
		return werr.Wrapf(err, "recording the revocation")
	}

	if affected != 1 {
		return werr.Wrapf(errorz.StorageFailure, "the revocation updated an unexpected number of rows")
	}

	_, err = s.auditor.AppendWithActor(ctx, audit.VaultSubject(proposed.VaultID), audit.EventTypeVaultVersionRevoked,
		stored.ArtifactHash, proposed.DecidedAt, actor)
	if err != nil {
		return werr.Wrapf(err, "recording the revocation in the audit chain")
	}

	return nil
}

// judgeRevocation judges, on the node's memory of the invitation's vault at
// the instant now, a revocation of the managers' acceptance of a later
// version. It runs before the rejection is signed and again under the vault
// lock. Every condition is read from what the node stored; in order, each
// answered with the first that fails:
//
//   - the invitation is stored for this vault (invitation.not_found);
//   - the node did not give up its seat in the vault: nothing more is
//     recorded there (withdrawn);
//   - the vault is not marked as restored from a backup: such a node cannot
//     tell whether the version took effect while it was away, so it revokes
//     nothing there, whatever else it recorded (vault.restored_from_backup);
//   - a revocation stored already is answered as it stands (settled), to a
//     request with the managers' confirmation (else
//     invitation.marks_missing);
//   - the managers' acceptance is stored on the invitation (not_accepted): an
//     undecided or expired invitation, a rejection of the managers or of
//     the node, and an acceptance known only by the version's hash are none;
//   - the version is not final for the node (final) and can still become
//     final for it (withdrawn);
//   - the hub's notice that the version expired before every participant
//     accepted it is stored for the version (no_expiry_notice);
//   - RevocationDelay has passed since the deadline (too_early);
//   - the managers confirmed that a participant did not accept the version
//     and will not (invitation.marks_missing).
//
// The refusals with a reason are invitation.revocation_not_allowed.
func judgeRevocation(memory vault.Memory, request revocationRequest, now time.Time) (revocationJudgement, error) {
	var none revocationJudgement

	invitation, ok := laterInvitation(memory, request.invitationID)
	if !ok {
		return none, werr.Wrapf(errorz.InvitationNotFound, "this signer has no invitation with that identifier")
	}

	settled, err := judgeRevocationStanding(memory, invitation, request)
	if err != nil || settled {
		return revocationJudgement{settled: settled, invitation: invitation}, err
	}

	err = judgeRevocableVersion(memory, invitation)
	if err != nil {
		return none, err
	}

	switch {
	case !expiredIncomplete(invitation):
		return none, revocationRefused(vault.RevocationRefusalNoExpiryNotice,
			"no notice that the version expired before every participant accepted it is stored")
	case now.Before(vault.RevocableFrom(invitation.ExpiresAt)):
		return none, revocationRefused(vault.RevocationRefusalTooEarly,
			"the delay after the version's deadline has not passed")
	case !request.participantsChecked:
		return none, werr.Wrapf(errorz.InvitationMarksMissing,
			"the managers did not confirm that a participant did not accept the version")
	}

	return revocationJudgement{settled: false, invitation: invitation}, nil
}

// judgeRevocationStanding is the part of judgeRevocation about the vault and
// the decisions on the invitation: a vault the node holds a seat in, not
// marked restored -- the seat first, as every decision of this signer asks
// (judgeVaultDecides) -- and an acceptance of the managers that stands, or a
// revocation stored already (settled), answered only to a request that
// carries the managers' confirmation as every revocation must.
func judgeRevocationStanding(
	memory vault.Memory, invitation vault.Invitation, request revocationRequest,
) (bool, error) {
	switch {
	case leftVault(memory):
		return false, revocationRefused(vault.RevocationRefusalWithdrawn, "this signer gave up its seat in the vault")
	case memory.Vault.RestoredFromBackup:
		return false, werr.Wrapf(errorz.VaultRestoredFromBackup, "this signer was restored from a backup")
	case invitation.Revocation != nil && !request.participantsChecked:
		return false, werr.Wrapf(errorz.InvitationMarksMissing,
			"the managers did not confirm that a participant did not accept the version")
	case invitation.Revocation != nil:
		return true, nil
	case invitation.Manager == nil || invitation.State != vault.InvitationStateAccepted:
		return false, revocationRefused(vault.RevocationRefusalNotAccepted,
			"the invitation carries no acceptance of the managers")
	default:
		return false, nil
	}
}

// judgeRevocableVersion refuses a version that is final for the node, or
// that can no longer become final for it: anything but a pending version
// not withdrawn for the node.
func judgeRevocableVersion(memory vault.Memory, invitation vault.Invitation) error {
	version, ok := storedVersion(memory, invitation.VaultHash)

	switch {
	case !ok:
		return werr.Wrapf(errors.Join(errorz.BackendFailure, vault.ErrIncompleteMemory),
			"the invitation's version is not stored exactly once")
	case version.Status == vault.VersionStatusFinal:
		return revocationRefused(vault.RevocationRefusalFinal, "the version is in force")
	case version.Status != vault.VersionStatusPending || memory.WithdrawnForNode(version.VaultHash):
		return revocationRefused(vault.RevocationRefusalWithdrawn,
			"the version can no longer become final for this signer")
	default:
		return nil
	}
}

// expiredIncomplete reports whether the invitation holds the hub's notice
// that its version expired before every participant accepted it. The node
// keeps only the first such notice it received, stored with the version it
// is about, and only when its verified decisions fall short of an
// acceptance by every participant; that last condition is judged again on
// what is read back, so a notice proving the version accepted by all never
// opens a revocation.
func expiredIncomplete(invitation vault.Invitation) bool {
	return invitation.ExpiryNotice != nil && !provesAcceptance(invitation.ExpiryNotice.Entry)
}

// firstVersionRevocation refuses a revocation of the invitation to a
// vault's first version: an accepted first version is the node's version of
// the vault, and any other has no acceptance to revoke.
func firstVersionRevocation(invitation vault.Invitation) error {
	if invitation.State == vault.InvitationStateAccepted {
		return revocationRefused(vault.RevocationRefusalFinal, "the vault's first version is in force")
	}

	return revocationRefused(vault.RevocationRefusalNotAccepted,
		"the invitation carries no acceptance of the managers")
}

// revocationRefused is invitation.revocation_not_allowed for the reason
// named, which the transport renders as the problem's detail.
func revocationRefused(refusal vault.RevocationRefusal, why string) error {
	return werr.Wrapf(errorz.InvitationRevocationNotAllowed.WithParam(errorz.ParamReason, refusal.String()), "%s", why)
}
