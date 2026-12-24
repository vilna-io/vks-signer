package vaultservice

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// errJoinRaced ends a unit that found no row for a vault and then could not
// insert one: another unit created it in between. The unit rolls back, and
// the frame is taken again in a unit of its own, which locks that row first.
var errJoinRaced = errors.New("another unit created the vault's row first")

// Invited takes a later version of a vault a hub proposes: the second layout
// at sequence 1 and above. It decides nothing on the node's behalf; it stores
// what the node's managers are to decide, and answers what they or the node
// decided already.
//
// In one unit, after the vault lock (a vault with no row locks nothing until
// it inserts one) and on the memory read under it:
//
//   - a version with an invitation is answered with the latest decision
//     stored for it (vault.Invitation.Latest, nil while undecided), the bytes
//     as they were stored, and judged no further;
//   - in a vault this node gave up its seat in, anything else is refused and
//     nothing is recorded;
//   - a version the node knows only by the hash of its own acceptance gets
//     its depth recorded, and the acceptance goes when that depth is final;
//   - a version stored without an invitation (a lineage entry, a version
//     made final from a lineage) is not offered again;
//   - anything else is judged by vault.Consider on the memory, for a node not
//     yet in the vault on the lineage held for the vault when it ends at the
//     version's predecessor, else on the lineage the node stored for that
//     predecessor. A considered version is stored pending with an undecided
//     invitation after the bound made room; a node joining the vault gets its
//     row and the lineage's entries. A version that passes every rule but
//     its deadline is stored the same way, undecided, in a vault the node
//     holds a row of: the node rejects it on its own at the next deadline
//     sweep (OwnRejections), like a version whose deadline came while it was
//     stored, and its managers can no longer decide it. A version with no
//     room, or deferred, refused or needing a lineage, stores nothing; for
//     the last the vault's lineage is asked for after the unit.
//
// Nothing is signed here: the node's own rejection is signed outside any
// transaction, after this unit committed. No audit event is written: only
// decisions are audited, and nothing here is one. The outcome says what
// happened, for the caller's log.
func (s *Versions) Invited(ctx context.Context, manifest artifacts.VaultManifest) (vault.Handled, error) {
	vaultID := ids.VaultID(manifest.VaultID)

	handled, err := s.invitedOnce(ctx, vaultID, manifest)
	if errors.Is(err, errJoinRaced) {
		handled, err = s.invitedOnce(ctx, vaultID, manifest)
	}

	if err != nil {
		return vault.Handled{}, werr.Wrapf(err, "taking a proposed vault version")
	}

	return handled, nil
}

func (s *Versions) invitedOnce(
	ctx context.Context, vaultID ids.VaultID, manifest artifacts.VaultManifest,
) (vault.Handled, error) {
	var handled vault.Handled

	err := s.inUnit(ctx, vaultID, func(ctx context.Context, unit vaultUnit, _ *vault.Vault) (afterCommit, error) {
		memory, err := s.versions.LoadMemory(ctx, vaultID)
		if err != nil {
			return afterCommit{}, werr.Wrapf(err, "reading the vault under its lock")
		}

		handled, err = unit.invited(ctx, memory, manifest)
		if err != nil {
			return afterCommit{}, err
		}

		return afterCommit{reports: nil, requestLineage: handled.Handling == vault.HandlingLineageRequested}, nil
	})

	return handled, err
}

func (u vaultUnit) invited(
	ctx context.Context, memory vault.Memory, manifest artifacts.VaultManifest,
) (vault.Handled, error) {
	hash := manifest.Hash()

	if invitation, ok := invitationFor(memory, hash); ok {
		answered := vault.HandledAs(vault.HandlingAnsweredStored)
		answered.Answer = invitation.Latest()

		return answered, nil
	}

	// A decision stored before the node gave up its seat is still answered
	// above; nothing new is recorded after it.
	if leftVault(memory) {
		return refusedFor(vault.ReasonMembershipReplaced), nil
	}

	if known, ok := hashOnlyFor(memory, hash); ok {
		return u.placeHashOnly(ctx, memory, known, manifest)
	}

	if storedTimes(memory, hash) > 0 {
		return vault.DroppedFor(vault.DropReasonVersionStored), nil
	}

	return u.consider(ctx, memory, manifest)
}

// consider judges a version the node holds nothing of yet, and stores it
// when the verdict shows it to the managers.
func (u vaultUnit) consider(
	ctx context.Context, memory vault.Memory, manifest artifacts.VaultManifest,
) (vault.Handled, error) {
	verdict, lineage, err := u.judge(ctx, memory, manifest)
	if err != nil {
		return vault.Handled{}, err
	}

	newcomer := memory.Vault == nil || memory.Vault.State == vault.StateJoining

	switch {
	case verdict.Outcome == vault.OutcomeConsidered && newcomer:
		return u.storeNewcomer(ctx, memory, manifest, lineage)
	case verdict.Outcome == vault.OutcomeConsidered:
		return u.storeVersion(ctx, memory, manifest)
	case verdict.Outcome == vault.OutcomeExpiredOnly:
		return u.storeLate(ctx, memory, manifest)
	default:
		return judged(verdict), nil
	}
}

// judge runs vault.Consider on the memory, for a node not yet in the vault
// on the lineage it takes the proposal on, and returns that lineage.
func (u vaultUnit) judge(
	ctx context.Context, memory vault.Memory, manifest artifacts.VaultManifest,
) (vault.Verdict, []artifacts.LineageEntry, error) {
	var none vault.Verdict

	self, err := u.self(ctx)
	if err != nil {
		return none, nil, err
	}

	var lineage []artifacts.LineageEntry

	if memory.Vault == nil || memory.Vault.State == vault.StateJoining {
		lineage, err = u.lineageFor(ctx, memory, manifest)
		if err != nil {
			return none, nil, err
		}
	}

	verdict := vault.Consider(vault.ConsiderInput{
		Memory: memory, Proposed: manifest, Lineage: lineage, Self: self, Now: u.now(),
	})

	return verdict, lineage, nil
}

// placeHashOnly records the depth of a version the node knows only by the
// hash of its own acceptance, once its manifest is seen and valid, and lets
// the acceptance go when the node's chain reaches that depth already: no
// version of a final depth can still bind the node.
func (u vaultUnit) placeHashOnly(
	ctx context.Context, memory vault.Memory, known vault.HashOnly, manifest artifacts.VaultManifest,
) (vault.Handled, error) {
	if !validLaterVersion(manifest) {
		return vault.Handled{
			Handling: vault.HandlingRefused, Reason: vault.ReasonManifestInvalid, Drop: "", Answer: nil,
			Changes: nil, Replaced: false,
		}, nil
	}

	hash := manifest.Hash()

	if !known.Sequence.Valid {
		_, err := u.records.SetHashOnlySequence(ctx, memory.Vault.VaultID, hash, manifest.Sequence)
		if err != nil {
			return vault.Handled{}, werr.Wrapf(err, "recording the depth of a version known only by hash")
		}
	}

	if manifest.Sequence <= memory.Vault.FinalSequence {
		_, err := u.records.DeleteHashOnly(ctx, memory.Vault.VaultID, hash)
		if err != nil {
			return vault.Handled{}, werr.Wrapf(err, "clearing an acceptance known only by hash at a final depth")
		}
	}

	return vault.HandledAs(vault.HandlingHashOnlyUpdated), nil
}

// lineageFor is the lineage a node not yet in the vault judges a proposal
// on: the lineage held for the vault when it ends at the proposal's
// predecessor, else the lineage it stored for that predecessor, else none.
// Either is verified again by vault.Consider.
func (u vaultUnit) lineageFor(
	ctx context.Context, memory vault.Memory, manifest artifacts.VaultManifest,
) ([]artifacts.LineageEntry, error) {
	held, found, err := u.lineages.HeldLineage(ctx, ids.VaultID(manifest.VaultID))
	if err != nil {
		return nil, werr.Wrapf(err, "reading the lineage held for the vault")
	}

	if found && len(held) > 0 && held[len(held)-1].Manifest.Hash() == manifest.PreviousVaultHash {
		return held, nil
	}

	return storedPath(memory, manifest, u.now()), nil
}

// storedPath is the lineage the node stored for the proposal's predecessor:
// the walk vault.Memory.NewcomerLineage makes for a stored proposal, made for
// this one as if it were stored. The caller established that it is not.
func storedPath(memory vault.Memory, manifest artifacts.VaultManifest, now time.Time) []artifacts.LineageEntry {
	if memory.Vault == nil {
		return nil
	}

	probe := memory
	probe.Versions = append(slices.Clone(memory.Versions), laterRow(manifest, vault.VersionStatusPending, now))

	lineage, ok := probe.NewcomerLineage(manifest.Hash())
	if !ok {
		return nil
	}

	return lineage
}

// storeVersion stores a version of a vault the node has a row of, pending,
// with its undecided invitation. The bound on undecided versions per previous
// version makes room first; with no room nothing is kept. In a vault the node
// is joining the versions it keeps are bounded across previous versions too:
// a late proposal on one previous version gives up the undecided proposals on
// every other, and the lineage entries no stored proposal reaches any more go.
//
// That path stores the late proposal alone, without the lineage it was judged
// on, and only when the version it follows is stored already: a proposal is
// never stored without what it rests on (the caller drops one that follows a
// version the vault does not hold). A late proposal can never be accepted and
// the node's own rejection of it reads only the version and its invitation,
// so nothing else of its lineage is needed; the proposals it gives up are
// ones a considered proposal would give up as well; and once the managers
// decided anything in the vault, a proposal on another first version is
// refused before it reaches here.
func (u vaultUnit) storeVersion(
	ctx context.Context, memory vault.Memory, manifest artifacts.VaultManifest,
) (vault.Handled, error) {
	joining := memory.Vault.State == vault.StateJoining

	err := u.dropOtherPredecessors(ctx, memory, manifest)
	if err != nil {
		return vault.Handled{}, err
	}

	room, err := u.versions.MakeRoomOnPredecessor(ctx, memory.Vault.VaultID, manifest.PreviousVaultHash)
	if err != nil {
		return vault.Handled{}, werr.Wrapf(err, "making room for the version")
	}

	// A guard against a storage fault, not a branch of the rules: eviction
	// always finds room, since at most one row per previous version is kept
	// by a removal record.
	if !room {
		return vault.HandledAs(vault.HandlingNoRoom), errDiscard
	}

	err = u.insertProposal(ctx, manifest, u.now())
	if err != nil {
		return vault.Handled{}, err
	}

	if joining {
		err = u.prune(ctx, memory.Vault.VaultID)
		if err != nil {
			return vault.Handled{}, err
		}
	}

	return vault.HandledAs(vault.HandlingStoredPending), nil
}

// dropOtherPredecessors gives up, in a vault the node is joining, the
// undecided proposals on every previous version but manifest's.
func (u vaultUnit) dropOtherPredecessors(
	ctx context.Context, memory vault.Memory, manifest artifacts.VaultManifest,
) error {
	if memory.Vault.State != vault.StateJoining {
		return nil
	}

	return u.dropUndecided(ctx, memory, manifest, func(version vault.Version) bool {
		return version.PreviousVaultHash != manifest.PreviousVaultHash
	})
}

// storeLate stores a version first seen after its deadline, in a vault the
// node holds a row of, when the version it follows is one the vault holds: a
// proposal is never stored without what it rests on. It is stored pending
// with an undecided invitation whose deadline has passed, the very rows a
// version whose deadline came while it was stored leaves, so the deadline
// sweep rejects it on the node's behalf, within the node's budget and with
// its exceptions. A vault with no row gets none: a hub cannot make the node
// keep anything for a vault it does not take part in by sending it versions
// that are already over.
func (u vaultUnit) storeLate(
	ctx context.Context, memory vault.Memory, manifest artifacts.VaultManifest,
) (vault.Handled, error) {
	switch {
	case memory.Vault == nil:
		return vault.DroppedFor(vault.DropReasonNoVault), nil
	case !followsHeldVersion(memory, manifest):
		return vault.DroppedFor(vault.DropReasonLineageNotHeld), nil
	default:
		return u.storeVersion(ctx, memory, manifest)
	}
}

// storeNewcomer stores a proposal a node not yet in the vault considered, on
// the lineage it was judged on. A vault with no row gets one, joining, that
// holds the lineage's first version, once the bound on joining vaults made
// room; a joining vault gives up its undecided earlier proposals (they are
// deleted: no withdrawal cause is true of them) and takes the lineage's first
// version when it holds another. The lineage's later entries are stored for
// the proposal -- an entry stored already is reused and now leads to it --
// the proposal is stored pending with its invitation, the entries no stored
// proposal reaches go, and the lineage held for the vault is let go. Nothing
// is audited and no participant becomes known: the managers decided nothing.
//
// The held lineage is let go first, before the bound on joining vaults is
// locked, so no row is waited for once that lock is held.
func (u vaultUnit) storeNewcomer(
	ctx context.Context, memory vault.Memory, manifest artifacts.VaultManifest, lineage []artifacts.LineageEntry,
) (vault.Handled, error) {
	vaultID := ids.VaultID(manifest.VaultID)
	changedAt := u.now()

	_, err := u.lineages.DropHeldLineage(ctx, vaultID)
	if err != nil {
		return vault.Handled{}, werr.Wrapf(err, "letting go of the lineage held for the vault")
	}

	if memory.Vault == nil {
		err = u.joinRow(ctx, lineage[0], changedAt)
	} else {
		err = u.retakeJoining(ctx, memory, manifest, lineage[0], changedAt)
	}

	if errors.Is(err, errNoRoom) {
		return vault.HandledAs(vault.HandlingNoRoom), errDiscard
	}

	if err != nil {
		return vault.Handled{}, err
	}

	err = u.versions.UpsertProvisional(ctx, vaultID, lineage[1:], manifest.Hash(), changedAt)
	if errors.Is(err, vault.ErrLineageEntryStored) {
		return vault.DroppedFor(vault.DropReasonEntryStored), errDiscard
	}

	if err != nil {
		return vault.Handled{}, werr.Wrapf(err, "storing the lineage entries of the proposal")
	}

	err = u.insertProposal(ctx, manifest, changedAt)
	if err != nil {
		return vault.Handled{}, err
	}

	err = u.prune(ctx, vaultID)
	if err != nil {
		return vault.Handled{}, err
	}

	return vault.HandledAs(vault.HandlingStoredPending), nil
}

// errNoRoom reports that the bound on joining vaults left no room for one
// more.
var errNoRoom = errors.New("no room for another joining vault")

// joinRow creates the joining row of a vault the node has no row of, holding
// root, the first entry of the lineage the proposal was judged on, once the
// bound on joining vaults made room.
func (u vaultUnit) joinRow(ctx context.Context, root artifacts.LineageEntry, changedAt time.Time) error {
	room, err := u.vaults.MakeRoomForJoining(ctx)
	if err != nil {
		return werr.Wrapf(err, "making room for a joining vault")
	}

	if !room {
		return werr.Wrapf(errNoRoom, "creating the joining vault")
	}

	inserted, err := u.vaults.InsertJoining(ctx, vault.NewJoining(root, changedAt))
	if err != nil {
		return werr.Wrapf(err, "creating the joining vault")
	}

	if !inserted {
		return werr.Wrapf(errJoinRaced, "creating the joining vault")
	}

	return nil
}

// retakeJoining readies a joining vault for a new proposal: its undecided
// earlier proposals go, and its first version becomes the lineage's when it
// differs, which the evaluator allows only while the managers decided
// nothing in the vault and the node keeps no rejection of its own there that
// it must still remember (vault.Memory.RootFixed). The rejections it may
// forget go with the first version; once they do, the vault holds no
// decision of either kind and counts against the bound on joining vaults
// again, so room is made there first.
func (u vaultUnit) retakeJoining(
	ctx context.Context, memory vault.Memory, manifest artifacts.VaultManifest, root artifacts.LineageEntry,
	changedAt time.Time,
) error {
	err := u.dropUndecided(ctx, memory, manifest, func(vault.Version) bool { return true })
	if err != nil {
		return err
	}

	if root.Manifest.Hash() != memory.Vault.VaultHash && holdsOwnRejection(memory) {
		room, roomErr := u.vaults.MakeRoomForJoining(ctx)
		if roomErr != nil {
			return werr.Wrapf(roomErr, "making room for a joining vault that forgets its rejections")
		}

		if !room {
			return werr.Wrapf(errNoRoom, "replacing the joining vault's first version")
		}
	}

	return u.takeRoot(ctx, memory.Vault, root, changedAt)
}

// holdsOwnRejection reports whether the vault holds a proposal the node
// rejected on its own.
func holdsOwnRejection(memory vault.Memory) bool {
	for _, invitation := range memory.Invitations {
		if invitation.NodeRejection != nil {
			return true
		}
	}

	return false
}

// followsHeldVersion reports whether the version a proposal follows is one
// the memory holds, so the proposal can be stored with what it rests on.
func followsHeldVersion(memory vault.Memory, manifest artifacts.VaultManifest) bool {
	_, held := memory.ManifestOf(manifest.PreviousVaultHash)

	return held
}

// takeRoot gives a joining vault the lineage's first version, with its root
// entry, when it holds another.
func (u vaultUnit) takeRoot(
	ctx context.Context, row *vault.Vault, root artifacts.LineageEntry, changedAt time.Time,
) error {
	if root.Manifest.Hash() == row.VaultHash {
		return nil
	}

	replaced, err := u.vaults.ReplaceJoiningRoot(ctx, row.VaultID, root, changedAt)
	if err != nil {
		return werr.Wrapf(err, "replacing the joining vault's first version")
	}

	return movedOne(replaced, "replacing the joining vault's first version")
}

// dropUndecided deletes, with its invitation, every stored proposal of a
// joining vault other than manifest that which selects and that carries no
// decision of either kind; a decided one is kept by the statement itself.
func (u vaultUnit) dropUndecided(
	ctx context.Context, memory vault.Memory, manifest artifacts.VaultManifest, which func(vault.Version) bool,
) error {
	hash := manifest.Hash()

	for _, version := range memory.Versions {
		if version.VaultHash == hash || version.Status == vault.VersionStatusProvisional ||
			version.Status == vault.VersionStatusFinal || !which(version) {
			continue
		}

		_, err := u.versions.DropProposal(ctx, memory.Vault.VaultID, version.VaultHash)
		if err != nil {
			return werr.Wrapf(err, "giving up an undecided earlier proposal")
		}
	}

	return nil
}

// prune deletes the lineage entries of a joining vault no stored proposal
// reaches any more.
func (u vaultUnit) prune(ctx context.Context, vaultID ids.VaultID) error {
	_, err := u.versions.PruneProvisional(ctx, vaultID)
	if err != nil {
		return werr.Wrapf(err, "pruning the lineage entries no proposal reaches")
	}

	return nil
}

// insertProposal stores a version pending and its invitation, undecided.
func (u vaultUnit) insertProposal(
	ctx context.Context, manifest artifacts.VaultManifest, receivedAt time.Time,
) error {
	version := laterRow(manifest, vault.VersionStatusPending, receivedAt)

	err := u.versions.InsertVersion(ctx, version)
	if err != nil {
		return werr.Wrapf(err, "storing the proposed version")
	}

	err = u.versions.InsertInvitation(ctx, vault.Invitation{
		InvitationID: ids.NewInvitationID(), VaultID: version.VaultID, VaultHash: version.VaultHash,
		Kind: vault.InvitationKindReplacement, State: vault.InvitationStatePending,
		Manager: nil, NodeRejection: nil, Revocation: nil, ExpiredAt: null.Null[time.Time]{}, ExpiryNotice: nil,
		ExpiresAt: version.ExpiresAt, ReceivedAt: receivedAt, CreatedAt: receivedAt, UpdatedAt: receivedAt,
	})
	if err != nil {
		return werr.Wrapf(err, "storing the invitation to the proposed version")
	}

	return nil
}

// invitationFor is the invitation stored for a later version of the vault.
func invitationFor(memory vault.Memory, hash string) (vault.Invitation, bool) {
	index := slices.IndexFunc(memory.Invitations, func(invitation vault.Invitation) bool {
		return invitation.VaultHash == hash
	})
	if index < 0 {
		var none vault.Invitation

		return none, false
	}

	return memory.Invitations[index], true
}

// hashOnlyFor is the node's own acceptance of a version it knows only by
// hash.
func hashOnlyFor(memory vault.Memory, hash string) (vault.HashOnly, bool) {
	index := slices.IndexFunc(memory.HashOnly, func(known vault.HashOnly) bool { return known.VaultHash == hash })
	if index < 0 {
		var none vault.HashOnly

		return none, false
	}

	return memory.HashOnly[index], true
}

// validLaterVersion reports whether manifest is a valid later version. The
// layout and sequence checks beyond Validate guard against a caller other
// than the router, which sends only second-layout versions of sequence 1 and
// above; the vault is the one the memory was read for.
func validLaterVersion(manifest artifacts.VaultManifest) bool {
	return manifest.Version == artifacts.VaultManifestVersion2 && manifest.Sequence >= 1 &&
		manifest.Validate() == nil
}

// laterRow is a later version as the node stores one it received.
func laterRow(manifest artifacts.VaultManifest, status vault.VersionStatus, receivedAt time.Time) vault.Version {
	return vault.Version{
		VaultID: ids.VaultID(manifest.VaultID), VaultHash: manifest.Hash(), Sequence: manifest.Sequence,
		PreviousVaultHash: manifest.PreviousVaultHash, Manifest: manifest, Status: status, BoundTo: "",
		Entry: nil, WithdrawalCause: null.Null[vault.WithdrawalCause]{},
		ExpiresAt: time.UnixMilli(manifest.ExpiresAtUnixMs).UTC(), ReceivedAt: receivedAt, StatusAt: receivedAt,
	}
}

// judged is the outcome of a verdict that stores nothing: a deferral, a
// request for the lineage, or a refusal -- a verdict this package does not
// know included -- with the rule that decided.
func judged(verdict vault.Verdict) vault.Handled {
	handled := vault.HandledAs(vault.HandlingRefused)

	switch verdict.Outcome {
	case vault.OutcomeDeferred:
		handled.Handling = vault.HandlingDeferred
	case vault.OutcomeNeedLineage:
		handled.Handling = vault.HandlingLineageRequested
	case vault.OutcomeConsidered, vault.OutcomeExpiredOnly, vault.OutcomeRefused:
		handled.Handling = vault.HandlingRefused
	default:
		// An outcome this package does not know stores nothing: refused.
	}

	handled.Reason = verdict.Reason

	return handled
}

// self is this node as the evaluator needs it.
func (u vaultUnit) self(ctx context.Context) (vault.Self, error) {
	metadata, err := u.identity.Metadata(ctx)
	if err != nil {
		return vault.Self{}, werr.Wrapf(err, "reading this signer's identity")
	}

	return vault.Self{
		SignerID: metadata.SignerID, IdentityFingerprint: metadata.IdentityFingerprint,
		EncryptionFingerprint: metadata.EncryptionFingerprint,
	}, nil
}
