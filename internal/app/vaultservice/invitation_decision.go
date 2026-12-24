package vaultservice

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// AcceptInvitation commits the managers' acceptance of one invitation and
// answers with the invitation as their list now shows it. Owners only.
//
// The invitation to a vault's first version is decided as it always was
// (DecideAuthenticated): it needs no body, and a body is ignored. The
// invitation to a later version is accepted only with every confirmation the
// managers give in dto.Body, and only while the node itself would still take
// the version (decideLater).
func (s *Service) AcceptInvitation(
	ctx context.Context, principal auth.Principal, dto AcceptDTO,
) (InvitationResp, error) {
	var unread vault.Self

	return s.decideInvitation(ctx, principal, laterRequest{
		invitationID: ids.InvitationID(dto.InvitationID), decision: vault.DecisionAccepted, body: dto.Body,
		self: unread,
	})
}

// RejectInvitation commits the managers' rejection of one invitation and
// answers with the invitation as their list now shows it. Owners only. A
// later version is rejected only in a vault not marked as restored from a
// backup, while its invitation waits for a decision, the node holds no
// acceptance of its own of the version, the version can still become final
// for the node and its deadline has not come.
func (s *Service) RejectInvitation(
	ctx context.Context, principal auth.Principal, invitationID ids.InvitationID,
) (InvitationResp, error) {
	var unread vault.Self

	return s.decideInvitation(ctx, principal, laterRequest{
		invitationID: invitationID, decision: vault.DecisionRejected, body: nil, self: unread,
	})
}

// decideInvitation authorizes the caller, finds the kind of the invitation
// and decides it the way its kind is decided.
func (s *Service) decideInvitation(
	ctx context.Context, principal auth.Principal, request laterRequest,
) (InvitationResp, error) {
	kind, err := s.invitationKind(ctx, principal, request.invitationID)
	if err != nil {
		return InvitationResp{}, err
	}

	if kind == vault.InvitationKindVault {
		return s.DecideAuthenticated(ctx, principal, DecideDTO{
			VaultID: request.invitationID.UUID(), Decision: string(request.decision),
		})
	}

	return s.decideLater(ctx, principal, request)
}

// invitationKind authorizes the caller before anything is read, then reads
// which kind of invitation the id names. An id no invitation carries -- a
// vault this node is only joining, a rejection of its own evicted to make
// room -- is not found.
func (s *Service) invitationKind(
	ctx context.Context, principal auth.Principal, invitationID ids.InvitationID,
) (vault.InvitationKind, error) {
	var kind vault.InvitationKind

	err := s.manager.Do(ctx, func(ctx context.Context) error {
		_, err := s.authorize(ctx, principal)
		if err != nil {
			return err
		}

		invitation, found, err := s.invitations.GetInvitation(ctx, invitationID)
		if err != nil {
			return werr.Wrapf(err, "reading the invitation to decide")
		}

		if !found {
			return werr.Wrapf(errorz.InvitationNotFound, "this signer has no invitation with that identifier")
		}

		kind = invitation.Kind

		return nil
	})
	if err != nil {
		return "", werr.Wrapf(err, "finding the invitation to decide")
	}

	return kind, nil
}

// laterRequest is one decision of the managers on an invitation: which, the
// verdict, for an acceptance the confirmations they gave, and this node as
// the evaluator judges it, once the decision is on a later version.
type laterRequest struct {
	invitationID ids.InvitationID
	decision     vault.Decision
	body         *AcceptBody
	self         vault.Self
}

// signedDecision is a decision signed outside any transaction, waiting for
// the transaction that stores it or discards it: what was signed, what it
// means, and the stored form of the signed artifact.
type signedDecision struct {
	proposed proposedDecision
	effects  laterEffects
	stored   *vault.StoredAcceptance
}

// laterJudgement is what the node's memory says about a decision on a later
// version: answered already by the same decision (settled), or open, with
// the invitation and version it is about and, for an acceptance, the marks
// as the node computed them.
type laterJudgement struct {
	settled    bool
	invitation vault.Invitation
	version    vault.Version
	marks      vault.AcceptanceMarks
}

// decideLater decides an invitation to a later version in the order every
// decision of this signer follows:
//
//  1. one short transaction authorizes the caller, then one consistent
//     read reads the node's memory of the vault and judges the decision on
//     it (judgeLater), so a decision the node would refuse is answered
//     before an identity signature is spent;
//  2. the decision is signed outside any transaction;
//  3. one transaction authorizes again, locks the vault row first, reads the
//     memory again under the lock and judges again with a fresh instant from
//     the clock -- the version, the vault and the accounts may all have moved
//     while the signature was made -- and only then stores the decision, for
//     an acceptance the participants of the version as known ones, and the
//     audit event, together.
//
// An acceptance fails closed: its marks, the at-risk hash included, are
// judged in step 3 on the list computed in that transaction, any error there
// commits nothing, and its answer is read in the same transaction with the
// list already computed. A rejection never depends on the at-risk list: it
// is judged without it, and its answer is read after the commit, by the read
// a GET of the invitation makes. If that read fails, the request reports
// the error and the rejection stands; the managers read the invitation again.
//
// A signature made for a state that no longer holds under the lock is
// discarded: it is never stored and never sent. The hub receives a stored
// decision as the answer to its next invitation of the version, never from
// this process.
func (s *Service) decideLater(
	ctx context.Context, principal auth.Principal, request laterRequest,
) (InvitationResp, error) {
	effects, err := laterEffectsOf(request.decision)
	if err != nil {
		return InvitationResp{}, err
	}

	err = judgeHashShape(request)
	if err != nil {
		return InvitationResp{}, err
	}

	request.self, err = s.self(ctx)
	if err != nil {
		return InvitationResp{}, err
	}

	signedAt := decisionInstant(s.now())

	first, err := s.judgeUnlocked(ctx, principal, request, signedAt)
	if err != nil {
		return InvitationResp{}, err
	}

	if first.settled {
		return s.decidedLater(ctx, request.invitationID, request.self.SignerID)
	}

	proposed := proposedDecision{
		VaultID: first.invitation.VaultID, VaultHash: first.invitation.VaultHash,
		Decision: request.decision, DecidedAt: signedAt,
	}

	signedBytes, err := s.sign(ctx, proposed, effects.verdict)
	if err != nil {
		return InvitationResp{}, err
	}

	signed := signedDecision{proposed: proposed, effects: effects, stored: storedAcceptance(proposed, signedBytes)}

	resp, err := s.commitLater(ctx, principal, request, signed)
	if err != nil {
		return InvitationResp{}, werr.Wrapf(err, "recording the decision on the later version")
	}

	if request.decision != vault.DecisionAccepted {
		return s.answerCommitted(ctx, request.invitationID, request.self.SignerID, "the rejection")
	}

	return resp, nil
}

// answerCommitted answers a decision this call committed with the
// invitation as a read after the commit shows it. The decision stands
// whatever the read answers. A read that fails is answered as decidedLater
// answers a repeat of the decision whose read fails: backend.failure joined
// to the cause, so the first answer and every retry carry one class.
func (s *Service) answerCommitted(
	ctx context.Context, invitationID ids.InvitationID, self ids.SignerID, decision string,
) (InvitationResp, error) {
	resp, err := s.readInvitation(ctx, invitationID, null.From(vault.InvitationKindReplacement), null.From(self))
	if err != nil {
		return InvitationResp{}, werr.Wrapf(errors.Join(errorz.BackendFailure, err),
			"%s is recorded; reading the invitation to answer with", decision)
	}

	return resp, nil
}

// judgeUnlocked is step 1 of decideLater: the caller is authorized in a
// unit of its own, whose locks a read-only unit cannot take, and the facts
// are then read in one consistent read, as a read of the invitation reads
// them. The at-risk list joins several statements over the backup tables,
// and a worker's confirmation may remove an older confirmed round with its
// keys between two of them; one snapshot never sees that round half gone.
func (s *Service) judgeUnlocked(
	ctx context.Context, principal auth.Principal, request laterRequest, now time.Time,
) (laterJudgement, error) {
	var judged laterJudgement

	authErr := s.manager.Do(ctx, func(ctx context.Context) error {
		_, err := s.authorize(ctx, principal)

		return err
	})
	if authErr != nil {
		return laterJudgement{}, werr.Wrapf(authErr, "judging the decision on the later version")
	}

	err := s.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		invitation, found, err := s.invitations.GetInvitation(ctx, request.invitationID)
		if err != nil {
			return werr.Wrapf(err, "reading the invitation to decide")
		}

		if !found || invitation.Kind != vault.InvitationKindReplacement {
			return werr.Wrapf(errorz.InvitationNotFound, "this signer has no invitation with that identifier")
		}

		memory, err := s.invitations.LoadMemory(ctx, invitation.VaultID)
		if err != nil {
			return werr.Wrapf(err, "reading the vault of the invitation")
		}

		judged, err = judgeLater(ctx, memory, request, now, newInvitationReader(s, null.From(request.self.SignerID)))

		return err
	})
	if err != nil {
		return laterJudgement{}, werr.Wrapf(err, "judging the decision on the later version")
	}

	return judged, nil
}

// commitLater is step 3 of decideLater. It answers an acceptance with the
// invitation as committed, and a rejection with nothing (decideLater reads
// it after the commit).
func (s *Service) commitLater(
	ctx context.Context, principal auth.Principal, request laterRequest, signed signedDecision,
) (InvitationResp, error) {
	var resp InvitationResp

	err := s.manager.Do(ctx, func(ctx context.Context) error {
		var err error

		resp, err = s.commitLaterIn(ctx, principal, request, signed)

		return err
	})
	if err != nil {
		return InvitationResp{}, werr.Wrapf(err, "committing the decision with its answer")
	}

	return resp, nil
}

// commitLaterIn is commitLater inside its transaction: authorize, lock the
// vault row, read the memory and judge again at a fresh instant, store what
// is still open, and for an acceptance read the answer with the reader that
// judged it, which computed the at-risk list once.
func (s *Service) commitLaterIn(
	ctx context.Context, principal auth.Principal, request laterRequest, signed signedDecision,
) (InvitationResp, error) {
	vaultID := signed.proposed.VaultID

	actor, err := s.authorize(ctx, principal)
	if err != nil {
		return InvitationResp{}, err
	}

	_, present, err := s.repo.GetLockByVaultID(ctx, vaultID)
	if err != nil {
		return InvitationResp{}, werr.Wrapf(err, "locking the vault")
	}

	if !present {
		return InvitationResp{}, werr.Wrapf(errorz.InvitationNotFound,
			"this signer has no invitation with that identifier")
	}

	memory, err := s.invitations.LoadMemory(ctx, vaultID)
	if err != nil {
		return InvitationResp{}, werr.Wrapf(err, "reading the vault under its lock")
	}

	now := decisionInstant(s.now())
	reader := newInvitationReader(s, null.From(request.self.SignerID))

	judged, err := judgeLater(ctx, memory, request, now, reader)
	if err != nil {
		return InvitationResp{}, err
	}

	if !judged.settled {
		err = s.storeLater(ctx, judged, signed, actor, now)
		if err != nil {
			return InvitationResp{}, err
		}
	}

	if request.decision != vault.DecisionAccepted {
		var answeredAfterCommit InvitationResp

		return answeredAfterCommit, nil
	}

	item, err := s.lookupInvitation(ctx, request.invitationID, null.From(vault.InvitationKindReplacement), reader)
	if err != nil {
		return InvitationResp{}, err
	}

	return InvitationResp{Item: item}, nil
}

// storeLater writes the decision judged open under the lock: the managers'
// decision on the invitation, for an acceptance every participant of the
// version as known from a version the managers accepted, and the audit
// event, last.
//
// None of these writes touches what accountsAtRisk reads -- the accounts,
// the backup rounds and copies, the held recovery key issues, the vault's
// versions, chain and removed participants -- and the answer of an
// acceptance relies on it: commitLaterIn answers with the list judged before
// these writes. A write here to any of those would make that answer stale.
func (s *Service) storeLater(
	ctx context.Context, judged laterJudgement, signed signedDecision, actor audit.Actor, now time.Time,
) error {
	proposed, effects, stored := signed.proposed, signed.effects, signed.stored
	invitation := judged.invitation
	if invitation.VaultHash != proposed.VaultHash || invitation.VaultID != proposed.VaultID {
		return werr.Wrapf(errorz.BackendFailure, "the invitation names another version than the one signed")
	}

	invitation.State = effects.state
	invitation.Manager = stored
	invitation.UpdatedAt = now

	affected, err := s.invitations.SetManagerDecision(ctx, invitation)
	if err != nil {
		return werr.Wrapf(err, "recording the managers' decision")
	}

	if affected != 1 {
		return werr.Wrapf(errorz.StorageFailure, "the managers' decision updated an unexpected number of rows")
	}

	payload := stored.ArtifactHash

	if proposed.Decision == vault.DecisionAccepted {
		err = s.invitations.AddKnown(ctx, proposed.VaultID, acceptedParticipants(judged.version), now)
		if err != nil {
			return werr.Wrapf(err, "recording the participants of the accepted version")
		}

		payload = judged.marks.Digest(stored.ArtifactHash)
	}

	_, err = s.auditor.AppendWithActor(ctx, audit.VaultSubject(proposed.VaultID), effects.auditEvent, payload,
		proposed.DecidedAt, actor)
	if err != nil {
		return werr.Wrapf(err, "recording the managers' decision in the audit chain")
	}

	return nil
}

// decidedLater answers a decision committed before this call with the
// invitation as it stands. Nothing was written by this call.
func (s *Service) decidedLater(
	ctx context.Context, invitationID ids.InvitationID, self ids.SignerID,
) (InvitationResp, error) {
	resp, err := s.readInvitation(ctx, invitationID, null.From(vault.InvitationKindReplacement), null.From(self))
	if err != nil {
		return InvitationResp{}, werr.Wrapf(errors.Join(errorz.BackendFailure, err), "reading the decided invitation")
	}

	return resp, nil
}

// judgeLater judges, on the node's memory of the invitation's vault at the
// instant now, a decision of the managers on an invitation to a later
// version. It runs before the decision is signed and again under the vault
// lock. In order, each answered with the first that fails:
//
//   - the invitation is stored for this vault (invitation.not_found);
//   - the node did not give up its seat in the vault: nothing more is
//     recorded there (invitation.withdrawn);
//   - the vault is not marked as restored from a backup: such a node may
//     have signed decisions it no longer remembers, so it decides nothing
//     there (vault.restored_from_backup);
//   - a decision of the managers is stored: the same one is answered as it
//     stands (settled), another one, or the node's own rejection, is
//     invitation.not_pending; so is a rejection of a version the node holds
//     its own acceptance of outside the invitation (known only by hash, or a
//     removal record), which only a revocation can take back;
//   - the version is not in force already (invitation.not_pending), not
//     withdrawn for the node and in a vault with no recorded conflict
//     (invitation.withdrawn), not expired;
//   - the invitation was not marked expired and its deadline has not come by
//     the clock (invitation.expired).
//
// That is all a rejection needs. An acceptance also needs:
//
//   - for a vault this node is joining, the lineage it stored for the
//     proposal, rebuilt from storage (invitation.withdrawn), which the
//     evaluator verifies again;
//   - the evaluator still showing the version to the managers: another live
//     acceptance of this node on the same previous version is
//     invitation.sibling_live, a passed deadline invitation.expired, any
//     other refusal invitation.withdrawn;
//   - the marks, each equal to what the node computes now: the version's
//     hash, the new holders confirmed, exactly the participants the version
//     removes from the version it follows (invitation.marks_missing), and
//     the hash of the at-risk list the node computes in this judgement, from
//     the facts this unit reads (invitation.accounts_unconfirmed): a list
//     that changed since the managers read it is refused, and they read it
//     again. A mark not given at all is invitation.marks_missing.
//
// A repeated request follows one rule for both paths of a decision. A
// requirement of the request itself is checked on every request, a repeat
// included (a revocation's participants_checked). A comparison with what
// the node computes is made only when the request decides something: once
// the decision is stored, a repeated acceptance is answered with it whatever
// marks it carries, because after the decision the computed sets -- the
// removed participants, the at-risk list -- no longer mean what the managers
// confirmed.
func judgeLater(
	ctx context.Context, memory vault.Memory, request laterRequest, now time.Time, reader *invitationReader,
) (laterJudgement, error) {
	var none laterJudgement

	judged, err := judgeLaterState(memory, request, now)
	if err != nil || judged.settled || request.decision != vault.DecisionAccepted {
		return judged, err
	}

	err = judgeConsidered(memory, judged.version, request.self, now)
	if err != nil {
		return none, err
	}

	judged.marks, err = judgeMarks(ctx, memory, judged.invitation, judged.version, request.body, reader)
	if err != nil {
		return none, err
	}

	return judged, nil
}

// judgeLaterState is the part of judgeLater a rejection needs: the
// invitation, the vault it is in, the decisions already taken on its
// version, the version and its deadline.
func judgeLaterState(memory vault.Memory, request laterRequest, now time.Time) (laterJudgement, error) {
	var none laterJudgement

	invitation, ok := laterInvitation(memory, request.invitationID)
	if !ok {
		return none, werr.Wrapf(errorz.InvitationNotFound, "this signer has no invitation with that identifier")
	}

	err := judgeVaultDecides(memory)
	if err != nil {
		return none, err
	}

	settled, err := judgeDecided(memory, invitation, request.decision)
	if err != nil || settled {
		return laterJudgement{settled: settled, invitation: invitation, version: none.version, marks: none.marks}, err
	}

	version, err := judgeOpenVersion(memory, invitation, now)
	if err != nil {
		return none, err
	}

	return laterJudgement{settled: false, invitation: invitation, version: version, marks: none.marks}, nil
}

// judgeVaultDecides refuses every decision in a vault this node gave up its
// seat in, where nothing more is recorded, and in a vault marked as
// restored from a backup, where the node may have signed decisions it no
// longer remembers.
func judgeVaultDecides(memory vault.Memory) error {
	if leftVault(memory) {
		return werr.Wrapf(errorz.InvitationWithdrawn, "this signer gave up its seat in the vault")
	}

	if memory.Vault.RestoredFromBackup {
		return werr.Wrapf(errorz.VaultRestoredFromBackup, "this signer was restored from a backup")
	}

	return nil
}

// judgeDecided answers a version this node decided already: the decision
// stored on the invitation, and for a rejection also the node's own
// acceptance of the version held outside the invitation.
func judgeDecided(memory vault.Memory, invitation vault.Invitation, decision vault.Decision) (bool, error) {
	settled, err := judgeStoredDecision(invitation, decision)
	if err != nil || settled {
		return settled, err
	}

	if decision == vault.DecisionRejected && acceptedByNode(memory, invitation.VaultHash) {
		return false, werr.Wrapf(errorz.InvitationNotPending,
			"this signer accepted the version already; an acceptance can only be revoked")
	}

	return false, nil
}

// judgeOpenVersion is the invitation's version when it can still be
// decided: stored, pending, and before its deadline.
func judgeOpenVersion(memory vault.Memory, invitation vault.Invitation, now time.Time) (vault.Version, error) {
	version, ok := storedVersion(memory, invitation.VaultHash)
	if !ok {
		return version, werr.Wrapf(errors.Join(errorz.BackendFailure, vault.ErrIncompleteMemory),
			"the invitation's version is not stored exactly once")
	}

	err := judgeVersionStatus(memory, version)
	if err != nil {
		return version, err
	}

	if invitation.State != vault.InvitationStatePending || invitation.ExpiredAt.Valid ||
		!now.Before(invitation.ExpiresAt) {
		return version, werr.Wrapf(errorz.InvitationExpired, "the invitation's deadline has passed")
	}

	return version, nil
}

// acceptedByNode reports whether an acceptance of this node binds the
// version outside its invitation: one it knows only by the version's hash,
// as a hub returns it after a restore, or the managers' removal record
// naming it. Such a version is decided; a rejection of it would put two
// opposite signatures of this node on one version.
func acceptedByNode(memory vault.Memory, vaultHash string) bool {
	for _, live := range memory.LiveAcceptances() {
		if live.VaultHash == vaultHash {
			return true
		}
	}

	return false
}

// judgeStoredDecision answers an invitation that carries a decision already:
// the managers' own decision when it is the one asked for (settled), any
// other decision as not pending.
func judgeStoredDecision(invitation vault.Invitation, decision vault.Decision) (bool, error) {
	switch {
	case invitation.NodeRejection != nil:
		return false, werr.Wrapf(errorz.InvitationNotPending, "this signer rejected the version on its own")
	case invitation.Manager == nil && invitation.Revocation == nil &&
		invitation.State != vault.InvitationStateAccepted && invitation.State != vault.InvitationStateRejected:
		return false, nil
	case invitation.Manager != nil && string(invitation.State) == string(decision):
		return true, nil
	default:
		return false, werr.Wrapf(errorz.InvitationNotPending, "the managers decided this invitation already")
	}
}

// judgeVersionStatus refuses a version the node no longer decides on: one in
// force already, withdrawn for the node, anything but a pending proposal, or
// any version of a vault with a recorded conflict.
// Its deadline is the invitation's to judge.
func judgeVersionStatus(memory vault.Memory, version vault.Version) error {
	switch {
	case version.Status == vault.VersionStatusFinal:
		return werr.Wrapf(errorz.InvitationNotPending, "the version is in force already")
	case version.Status != vault.VersionStatusPending || memory.WithdrawnForNode(version.VaultHash):
		return werr.Wrapf(errorz.InvitationWithdrawn, "the version can no longer become final for this signer")
	case len(memory.Conflicts) > 0:
		// Two versions of one depth both claimed to be final: the node follows
		// no later version of the vault, and its managers' list shows the
		// version as withdrawn. Neither decision is signed for it.
		return werr.Wrapf(errorz.InvitationWithdrawn, "a conflict is recorded in the vault")
	default:
		return nil
	}
}

// judgeConsidered runs the evaluator on the memory as it stands: the version
// must still be one the node shows its managers for a decision. A vault the
// node is joining is judged on the lineage it stored for the proposal.
func judgeConsidered(memory vault.Memory, version vault.Version, self vault.Self, now time.Time) error {
	var lineage []artifacts.LineageEntry

	if memory.Vault.State == vault.StateJoining {
		var ok bool

		lineage, ok = memory.NewcomerLineage(version.VaultHash)
		if !ok {
			return werr.Wrapf(errorz.InvitationWithdrawn, "the lineage the proposal rests on is no longer stored")
		}
	}

	verdict := vault.Consider(vault.ConsiderInput{
		Memory: memory, Proposed: version.Manifest, Lineage: lineage, Self: self, Now: now,
	})

	switch {
	case verdict.Outcome == vault.OutcomeConsidered:
		return nil
	case verdict.Reason == vault.ReasonSiblingLive:
		return werr.Wrapf(errorz.InvitationSiblingLive,
			"another acceptance of this signer is live on the same previous version")
	case verdict.Outcome == vault.OutcomeExpiredOnly:
		return werr.Wrapf(errorz.InvitationExpired, "the version's deadline has passed")
	case verdict.Reason == vault.ReasonRestoredFromBackup:
		return werr.Wrapf(errorz.VaultRestoredFromBackup, "this signer was restored from a backup")
	default:
		return werr.Wrapf(errorz.InvitationWithdrawn, "the version can no longer become final for this signer")
	}
}

// judgeMarks compares each mark the managers gave with what the node
// computes itself now, with the reader of the judging unit, and returns the
// marks as the node computed them.
func judgeMarks(
	ctx context.Context, memory vault.Memory, invitation vault.Invitation, version vault.Version, body *AcceptBody,
	reader *invitationReader,
) (vault.AcceptanceMarks, error) {
	var none vault.AcceptanceMarks

	removed, err := removedByVersion(memory, invitation, version)
	if err != nil {
		return none, err
	}

	if body == nil || body.VersionHashConfirmed != invitation.VaultHash || !body.NewHoldersConfirmed {
		return none, werr.Wrapf(errorz.InvitationMarksMissing,
			"the version's hash and its new holders are not confirmed")
	}

	removedConfirmed, given := body.RemovedConfirmed.Get()
	if !given || !vault.SameMembers(removedConfirmed, signerUUIDs(removed)) {
		return none, werr.Wrapf(errorz.InvitationMarksMissing,
			"the confirmed participants are not the ones the version removes")
	}

	confirmed, given := body.AtRiskHash.Get()
	if !given {
		return none, werr.Wrapf(errorz.InvitationMarksMissing, "the at-risk list is not confirmed")
	}

	list, err := reader.accountsAtRisk(ctx, memory, version.Manifest)
	if err != nil {
		return none, err
	}

	computed := vault.AtRiskHash(list)
	if confirmed != computed {
		return none, werr.Wrapf(errorz.InvitationAccountsUnconfirmed,
			"the confirmed at-risk hash is not the hash of the accounts at risk")
	}

	return vault.AcceptanceMarks{
		VersionHash: invitation.VaultHash, NewHolders: true, Removed: removed, AtRiskHash: computed,
	}, nil
}

// judgeHashShape refuses, before anything is read, an acceptance whose
// at-risk hash is not of the shape every at-risk hash has: no list hashes to
// it, so it confirms none (invitation.marks_missing). A hash of the right
// shape is compared with the node's as a plain string.
func judgeHashShape(request laterRequest) error {
	if request.decision != vault.DecisionAccepted || request.body == nil {
		return nil
	}

	hash, given := request.body.AtRiskHash.Get()
	if given && !vault.WellFormedAtRiskHash(hash) {
		return werr.Wrapf(errorz.InvitationMarksMissing, "the confirmed at-risk hash is not an at-risk hash")
	}

	return nil
}

// removedByVersion names the participants the version removes from the
// version it follows, as the managers' list shows them.
func removedByVersion(
	memory vault.Memory, invitation vault.Invitation, version vault.Version,
) ([]ids.SignerID, error) {
	detail, err := memory.InvitationDetail(vault.InvitationRow{
		InvitationID: invitation.InvitationID, Kind: vault.InvitationKindReplacement, VaultID: invitation.VaultID,
		VaultHash: invitation.VaultHash, Sequence: version.Sequence, ShownState: vault.ShownStatePending,
		ReceivedAt: invitation.ReceivedAt, ExpiresAt: invitation.ExpiresAt,
	})
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.BackendFailure, err), "placing the invitation")
	}

	previous, ok := detail.Previous.Get()
	if !ok {
		return nil, werr.Wrapf(errors.Join(errorz.BackendFailure, vault.ErrIncompleteMemory),
			"the version the invitation's version follows is not stored")
	}

	participants := vault.RemovedBy(previous, detail.Manifest)
	removed := make([]ids.SignerID, 0, len(participants))

	for _, participant := range participants {
		removed = append(removed, ids.SignerID(participant.SignerID))
	}

	return removed, nil
}

// laterInvitation is the invitation to a later version with this id, when
// the memory holds exactly one and it is of the memory's vault.
func laterInvitation(memory vault.Memory, id ids.InvitationID) (vault.Invitation, bool) {
	var (
		found   vault.Invitation
		matches int
	)

	for _, invitation := range memory.Invitations {
		if invitation.InvitationID == id {
			found = invitation
			matches++
		}
	}

	ok := matches == 1 && memory.Vault != nil && found.VaultID == memory.Vault.VaultID &&
		found.Kind == vault.InvitationKindReplacement

	return found, ok
}

// acceptedParticipants is every participant of the version, known from a
// version the managers accepted after the version it follows.
func acceptedParticipants(version vault.Version) []vault.KnownParticipant {
	known := make([]vault.KnownParticipant, 0, len(version.Manifest.Participants))

	for _, participant := range version.Manifest.Participants {
		known = append(known, vault.KnownParticipant{
			SignerID:              ids.SignerID(participant.SignerID),
			IdentityFingerprint:   participant.IdentityKeyFingerprint,
			EncryptionFingerprint: participant.EncryptionKeyFingerprint,
			Seat:                  participant.Seat,
			Origin:                vault.KnownOriginAcceptedProposal,
			SourceVaultHash:       version.VaultHash,
			PreviousVaultHash:     version.PreviousVaultHash,
		})
	}

	return known
}

// self is this node as the evaluator needs it.
func (s *Service) self(ctx context.Context) (vault.Self, error) {
	metadata, err := s.identity.Metadata(ctx)
	if err != nil {
		return vault.Self{}, werr.Wrapf(err, "reading this signer's identity")
	}

	return vault.Self{
		SignerID: metadata.SignerID, IdentityFingerprint: metadata.IdentityFingerprint,
		EncryptionFingerprint: metadata.EncryptionFingerprint,
	}, nil
}

func signerUUIDs(values []ids.SignerID) []uuid.UUID {
	out := make([]uuid.UUID, 0, len(values))
	for _, value := range values {
		out = append(out, value.UUID())
	}

	return out
}

// laterEffects is everything a verdict on a later version means: the state
// the invitation records, the verdict signed and the audit event.
type laterEffects struct {
	state      vault.InvitationState
	verdict    artifacts.Decision
	auditEvent audit.EventType
}

func laterEffectsOf(decision vault.Decision) (laterEffects, error) {
	switch decision {
	case vault.DecisionAccepted:
		return laterEffects{
			state: vault.InvitationStateAccepted, verdict: artifacts.DecisionAccepted,
			auditEvent: audit.EventTypeVaultVersionAccepted,
		}, nil
	case vault.DecisionRejected:
		return laterEffects{
			state: vault.InvitationStateRejected, verdict: artifacts.DecisionRejected,
			auditEvent: audit.EventTypeVaultVersionRejected,
		}, nil
	default:
		return laterEffects{}, werr.Wrapf(errorz.VaultDecisionInvalid,
			"a vault decision is either an acceptance or a rejection")
	}
}
