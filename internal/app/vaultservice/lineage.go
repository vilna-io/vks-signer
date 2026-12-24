package vaultservice

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// Lineage takes a vault's lineage a hub sends. It verifies the lineage first
// (artifacts.VerifyLineage: continuity, every later version accepted by each
// of its participants, the successor conditions, fresh holders) and that it
// is the lineage of the vault the frame names; anything else is dropped
// before the vault is touched. The decision times inside the acceptances are
// kept as signed and never compared with a clock.
//
// Then, in one unit after the vault lock:
//
//   - a vault this node gave up its seat in: refused, nothing recorded;
//   - a vault the node holds as a member (accepted, joined): the lineage is
//     placed against the node's chain (applyMemberLineage), and the
//     conflicts it recorded are reported after the commit;
//   - a vault with no row, or one the node is joining without a live
//     acceptance of its own there: the lineage is held for the proposal it
//     leads to (one per vault, the bound on held lineages evicting the
//     oldest). In a joining vault it is also bound at once to the newest
//     stored undecided proposal that follows its last version, when it starts
//     at the first version the vault holds. Its first version must be the
//     vault's own once its managers decided anything there or while the node
//     must still remember a rejection of its own of a proposal resting on it
//     (vault.Memory.RootFixed). A first version that names seats comes with
//     every participant's acceptance, which the verification above checked
//     and the joining row keeps with it;
//   - anything else: dropped.
func (s *Versions) Lineage(
	ctx context.Context, vaultID ids.VaultID, entries []artifacts.LineageEntry,
) (vault.Handled, error) {
	if !verifiedLineage(entries) {
		return vault.DroppedFor(vault.DropReasonUnverified), nil
	}

	if ids.VaultID(entries[0].Manifest.VaultID) != vaultID {
		return vault.DroppedFor(vault.DropReasonOtherVault), nil
	}

	var handled vault.Handled

	err := s.inUnit(ctx, vaultID, func(ctx context.Context, unit vaultUnit, _ *vault.Vault) (afterCommit, error) {
		memory, err := s.versions.LoadMemory(ctx, vaultID)
		if err != nil {
			return afterCommit{}, werr.Wrapf(err, "reading the vault under its lock")
		}

		var reports []vault.Conflict

		handled, reports, err = unit.lineage(ctx, memory, entries)

		return afterCommit{reports: reports, requestLineage: false}, err
	})
	if err != nil {
		return vault.Handled{}, werr.Wrapf(err, "taking a vault lineage")
	}

	return handled, nil
}

func (u vaultUnit) lineage(
	ctx context.Context, memory vault.Memory, entries []artifacts.LineageEntry,
) (vault.Handled, []vault.Conflict, error) {
	row := memory.Vault

	switch {
	case row == nil:
		handled, err := u.newcomerLineage(ctx, memory, entries)

		return handled, nil, err
	case leftVault(memory):
		return refusedFor(vault.ReasonMembershipReplaced), nil, nil
	case row.State == vault.StateAccepted || row.State == vault.StateJoined:
		return u.memberLineage(ctx, memory, entries)
	case row.State == vault.StateJoining:
		handled, err := u.newcomerLineage(ctx, memory, entries)

		return handled, nil, err
	default:
		return vault.DroppedFor(vault.DropReasonNotJoinable), nil, nil
	}
}

// newcomerLineage holds a lineage for a vault the node has no row of or is
// joining, after binding it to a stored proposal it leads to.
func (u vaultUnit) newcomerLineage(
	ctx context.Context, memory vault.Memory, entries []artifacts.LineageEntry,
) (vault.Handled, error) {
	root := entries[0].Manifest

	switch {
	case !vault.IsFirstVersion(root):
		// The verification refuses such a root already; this keeps the rule
		// with the code that relies on it.
		return vault.DroppedFor(vault.DropReasonRootLayout), nil
	case memory.Vault == nil:
		return u.holdLineage(ctx, entries)
	case len(memory.LiveAcceptances()) > 0:
		return vault.DroppedFor(vault.DropReasonLiveAcceptance), nil
	case root.Hash() != memory.Vault.VaultHash && memory.RootFixed(u.now()):
		return vault.DroppedFor(vault.DropReasonRootMismatch), nil
	}

	given, err := u.bindLineage(ctx, memory, entries)
	if err != nil {
		return given, err
	}

	return u.holdLineage(ctx, entries)
}

// memberLineage places a lineage against the chain of a vault the node holds.
func (u vaultUnit) memberLineage(
	ctx context.Context, memory vault.Memory, entries []artifacts.LineageEntry,
) (vault.Handled, []vault.Conflict, error) {
	outcome, err := u.applyMemberLineage(ctx, memory, entries)
	if errors.Is(err, ErrChainRefused) {
		return vault.DroppedFor(vault.DropReasonUnverified), nil, errDiscard
	}

	if err != nil {
		return vault.Handled{}, nil, err
	}

	applied := vault.HandledAs(vault.HandlingLineageApplied)
	applied.Replaced = outcome.Replaced

	for _, change := range outcome.Changes {
		applied.Changes = append(applied.Changes, change.Change)
	}

	return applied, outcome.Reports, nil
}

// bindLineage stores a verified lineage for the newest undecided proposal of
// a joining vault that follows its last version. Every stored proposal rests
// on the first version the vault holds, so a lineage from another first
// version leads to none of them and binds nothing; replacing the first
// version here would take away what the vault's other proposals rest on.
// With nothing to bind to it does nothing; the outcome it returns matters
// only with an error, when the binding is given up.
func (u vaultUnit) bindLineage(
	ctx context.Context, memory vault.Memory, entries []artifacts.LineageEntry,
) (vault.Handled, error) {
	held := vault.HandledAs(vault.HandlingLineageHeld)

	proposal, ok := newestUndecidedOn(memory, entries[len(entries)-1].Manifest.Hash())
	if !ok || entries[0].Manifest.Hash() != memory.Vault.VaultHash {
		return held, nil
	}

	changedAt := u.now()

	err := u.versions.UpsertProvisional(ctx, memory.Vault.VaultID, entries[1:], proposal.VaultHash, changedAt)
	if errors.Is(err, vault.ErrLineageEntryStored) {
		return vault.DroppedFor(vault.DropReasonEntryStored), errDiscard
	}

	if err != nil {
		return held, werr.Wrapf(err, "storing the lineage entries of a stored proposal")
	}

	return held, u.prune(ctx, memory.Vault.VaultID)
}

// holdLineage holds a verified lineage for the vault. While another unit is
// changing the lineage held for the vault nothing is held and nothing this
// unit wrote is kept; the hub's next delivery tries again.
func (u vaultUnit) holdLineage(ctx context.Context, entries []artifacts.LineageEntry) (vault.Handled, error) {
	err := u.lineages.HoldLineage(ctx, ids.VaultID(entries[0].Manifest.VaultID), entries, u.now())
	if errors.Is(err, vault.ErrHeldLineageBusy) {
		return vault.DroppedFor(vault.DropReasonHeldLineageBusy), errDiscard
	}

	if err != nil {
		return vault.Handled{}, werr.Wrapf(err, "holding the vault lineage")
	}

	return vault.HandledAs(vault.HandlingLineageHeld), nil
}

// newestUndecidedOn is the newest stored proposal of the vault that follows
// previous and carries no decision of either kind.
func newestUndecidedOn(memory vault.Memory, previous string) (vault.Version, bool) {
	var (
		newest vault.Version
		found  bool
	)

	for _, version := range memory.Versions {
		if version.PreviousVaultHash != previous || !undecidedProposal(memory, version) {
			continue
		}

		if !found || version.ReceivedAt.After(newest.ReceivedAt) {
			newest, found = version, true
		}
	}

	return newest, found
}

// undecidedProposal reports whether a stored version can still be decided
// and carries no decision of either kind.
func undecidedProposal(memory vault.Memory, version vault.Version) bool {
	if !undecidedStatus(version.Status) {
		return false
	}

	invitation, ok := invitationFor(memory, version.VaultHash)

	return !ok || (invitation.Manager == nil && invitation.NodeRejection == nil && invitation.Revocation == nil)
}

// verifiedLineage reports whether a lineage verifies on its own.
func verifiedLineage(entries []artifacts.LineageEntry) bool {
	return artifacts.VerifyLineage(entries) == nil
}
