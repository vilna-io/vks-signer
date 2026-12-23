package vaultservice

import (
	"context"
	"slices"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// ConfirmRemoval records the managers' confirmation that this node leaves a
// vault with the version whose hash they entered, and answers with the vault
// as it now stands. Owners only.
//
// Nothing is signed: the record is the node's own memory that it is bound to
// that version. While it stands the node takes no other version that follows
// the same previous version -- the managers accept none (an acceptance is
// refused as a sibling) and none the hub proposes is considered -- and the
// node never rejects the recorded version on its own. It lapses only when
// the version is withdrawn, which a participant's verified rejection does;
// when the version becomes final the node leaves the vault by the chain's
// own step, which settles the record.
//
// With no signature to spend, the confirmation is judged once, where it
// counts: in one transaction that authorizes the caller, locks the vault row
// first, reads the memory under the lock and judges it (judgeRemoval), then
// stores the record and its audit event together and reads the answer.
func (s *Service) ConfirmRemoval(
	ctx context.Context, principal auth.Principal, dto ConfirmRemovalDTO,
) (FindResp, error) {
	vaultID := ids.VaultID(dto.VaultID)

	var standing VaultStanding

	err := s.manager.Do(ctx, func(ctx context.Context) error {
		var confirmErr error

		standing, confirmErr = s.confirmRemovalIn(ctx, principal, vaultID, dto.VaultHash)

		return confirmErr
	})
	if err != nil {
		return FindResp{}, werr.Wrapf(err, "recording this signer's removal")
	}

	seated, err := s.seated(ctx, []VaultStanding{standing})
	if err != nil {
		return FindResp{}, err
	}

	return s.respMapper.ToOneResp(seated[0]), nil
}

// confirmRemovalIn is ConfirmRemoval inside its transaction.
func (s *Service) confirmRemovalIn(
	ctx context.Context, principal auth.Principal, vaultID ids.VaultID, vaultHash string,
) (VaultStanding, error) {
	actor, err := s.authorize(ctx, principal)
	if err != nil {
		return VaultStanding{}, err
	}

	self, err := s.self(ctx)
	if err != nil {
		return VaultStanding{}, err
	}

	_, present, err := s.repo.GetLockByVaultID(ctx, vaultID)
	if err != nil {
		return VaultStanding{}, werr.Wrapf(err, "locking the vault")
	}

	if !present {
		return VaultStanding{}, werr.Wrapf(errorz.VaultNotFound, "this signer has no vault with that identifier")
	}

	memory, err := s.invitations.LoadMemory(ctx, vaultID)
	if err != nil {
		return VaultStanding{}, werr.Wrapf(err, "reading the vault under its lock")
	}

	judged, err := judgeRemoval(memory, self, vaultHash)
	if err != nil {
		return VaultStanding{}, err
	}

	if !judged.settled {
		memory, err = s.storeRemoval(ctx, memory, judged.offer, actor)
		if err != nil {
			return VaultStanding{}, err
		}
	}

	return s.standing(ctx, memory)
}

// storeRemoval writes the removal record judged open under the lock and its
// audit event, named by the version's hash, and reads the memory again.
func (s *Service) storeRemoval(
	ctx context.Context, memory vault.Memory, offer vault.Version, actor audit.Actor,
) (vault.Memory, error) {
	vaultID := memory.Vault.VaultID
	recordedAt := decisionInstant(s.now())

	recorded, err := s.invitations.InsertRemovalRecord(ctx, vaultID, vault.RemovalRecord{
		PreviousVaultHash: offer.PreviousVaultHash, RemovingVaultHash: offer.VaultHash, RecordedAt: recordedAt,
	})
	if err != nil {
		return vault.Memory{}, werr.Wrapf(err, "recording this signer's removal")
	}

	if !recorded {
		return vault.Memory{}, werr.Wrapf(errorz.StorageFailure,
			"a removal record the vault lock showed absent was stored already")
	}

	_, err = s.auditor.AppendWithActor(ctx, audit.VaultSubject(vaultID), audit.EventTypeVaultRemovalRecorded,
		offer.VaultHash, recordedAt, actor)
	if err != nil {
		return vault.Memory{}, werr.Wrapf(err, "recording this signer's removal in the audit chain")
	}

	after, err := s.invitations.LoadMemory(ctx, vaultID)
	if err != nil {
		return vault.Memory{}, werr.Wrapf(err, "reading the vault after the removal record")
	}

	return after, nil
}

// removalJudgement is what the node's memory says about a removal record:
// recorded already for that version (settled), or open, with the offered
// version.
type removalJudgement struct {
	settled bool
	offer   vault.Version
}

// judgeRemoval judges, on the node's memory of the vault under its lock, the
// managers' confirmation that this node leaves the vault with the version
// named by vaultHash. In order, each answered with the first that fails:
//
//   - the node holds the vault: a vault it has no row of, or is only joining,
//     is vault.not_found;
//   - the node did not give up its seat in the vault: it holds no current
//     version to leave (not_current);
//   - the vault is not marked as restored from a backup
//     (vault.restored_from_backup);
//   - a record for that version stands already: answered as it stands
//     (settled);
//   - the hash is a version the hub offered as removing this node: stored
//     exactly once as an offer, or as a withdrawn version, that leaves this
//     node out of a seat the version it follows gives it (unknown_hash) --
//     one answer for a hash the node does not store and for any version
//     that does not remove it;
//   - the version follows the node's current final version, one deeper
//     (not_current);
//   - it can still become final (withdrawn);
//   - no acceptance of the node binds it on that previous version: a live
//     acceptance of another version, another removal record, or an
//     acceptance known only by hash, which binds on every previous version
//     (sibling_live);
//   - the node's own rules for a removal offer still pass on the memory read
//     under the lock (vault.ConsiderRemovalOffer): a version that would seat
//     a former participant again can never become final for this node
//     (withdrawn).
//
// The refusals with a reason are vault.removal_not_allowed.
func judgeRemoval(memory vault.Memory, self vault.Self, vaultHash string) (removalJudgement, error) {
	var none vault.Version

	settled, err := judgeRemovalVault(memory, vaultHash)
	if err != nil || settled {
		return removalJudgement{settled: settled, offer: none}, err
	}

	offer, ok := removalOffer(memory, self, vaultHash)
	if !ok {
		return removalJudgement{settled: false, offer: none}, removalRefused(vault.RemovalRefusalUnknownHash,
			"no version removing this signer has that hash")
	}

	err = judgeOffer(memory, offer)
	if err != nil {
		return removalJudgement{settled: false, offer: none}, err
	}

	// A version that fails the node's rules for a removal offer on the
	// memory read under the lock -- one that would seat a former participant
	// again, or in a vault with a recorded conflict -- can never become final
	// for this node.
	if verdict := vault.ConsiderRemovalOffer(memory, offer.Manifest); verdict.Outcome != vault.OutcomeConsidered {
		return removalJudgement{settled: false, offer: none}, removalRefused(vault.RemovalRefusalWithdrawn,
			"the version fails this signer's rules for a removal offer: "+verdict.Reason.String())
	}

	return removalJudgement{settled: false, offer: offer}, nil
}

// judgeRemovalVault is the part of judgeRemoval about the vault: held, with
// this node's seat, not marked restored, and whether the record stands
// already.
func judgeRemovalVault(memory vault.Memory, vaultHash string) (bool, error) {
	switch {
	case memory.Vault == nil || memory.Vault.State == vault.StateJoining:
		return false, werr.Wrapf(errorz.VaultNotFound, "this signer has no vault with that identifier")
	case leftVault(memory):
		return false, removalRefused(vault.RemovalRefusalNotCurrent, "this signer gave up its seat in the vault")
	case memory.Vault.RestoredFromBackup:
		return false, werr.Wrapf(errorz.VaultRestoredFromBackup, "this signer was restored from a backup")
	}

	return slices.ContainsFunc(memory.Removals, func(record vault.RemovalRecord) bool {
		return record.RemovingVaultHash == vaultHash
	}), nil
}

// judgeOffer is the part of judgeRemoval about the offered version: on the
// node's current version, able to become final, and bound by no other
// acceptance of the node on that previous version.
func judgeOffer(memory vault.Memory, offer vault.Version) error {
	current, onChain := memory.CurrentFinal()

	switch {
	case !onChain || offer.PreviousVaultHash != current.VaultHash || offer.Sequence != current.Sequence+1:
		return removalRefused(vault.RemovalRefusalNotCurrent,
			"the version does not follow this signer's current version")
	case offer.Status != vault.VersionStatusRemovalOffer || memory.WithdrawnForNode(offer.VaultHash):
		return removalRefused(vault.RemovalRefusalWithdrawn, "the version can no longer become final")
	case slices.ContainsFunc(memory.LiveAcceptances(), func(live vault.LiveAcceptance) bool {
		return live.VaultHash != offer.VaultHash &&
			(live.PreviousVaultHash == offer.PreviousVaultHash || live.PreviousVaultHash == "")
	}):
		return removalRefused(vault.RemovalRefusalSiblingLive,
			"another acceptance of this signer is live on the same previous version")
	default:
		return nil
	}
}

// removalOffer is the version with this hash when it is one the hub offered
// as removing this node: stored exactly once, as an offer or withdrawn, and
// leaving this node out of a seat the version it follows -- a version the
// memory holds exactly once -- gives it. A version the hub proposed to this
// node is never one: the node does not consider a version that takes its
// seat.
func removalOffer(memory vault.Memory, self vault.Self, vaultHash string) (vault.Version, bool) {
	version, stored := storedVersion(memory, vaultHash)
	offered := version.Status == vault.VersionStatusRemovalOffer || version.Status == vault.VersionStatusWithdrawn

	if !stored || !offered {
		return version, false
	}

	previous, held := memory.ManifestOf(version.PreviousVaultHash)
	if !held {
		return version, false
	}

	return version, slices.ContainsFunc(vault.RemovedBy(previous, version.Manifest),
		func(holder artifacts.Participant) bool { return ids.SignerID(holder.SignerID) == self.SignerID })
}

// removalRefused is vault.removal_not_allowed for the reason named, which
// the transport renders as the problem's detail.
func removalRefused(refusal vault.RemovalRefusal, why string) error {
	return werr.Wrapf(errorz.VaultRemovalNotAllowed.WithParam(errorz.ParamReason, refusal.String()), "%s", why)
}
