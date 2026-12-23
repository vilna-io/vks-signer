package vaultservice

import (
	"bytes"
	"context"
	"maps"
	"slices"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// OwnDecisions takes back the node's own earlier decisions in a vault, as a
// hub returns them after the node was restored from a backup. In a vault not
// marked as restored, one with no row, or one this node gave up its seat in,
// the frame is ignored, and nothing beyond the vault row is read.
//
// Each decision counts only when it decodes to exactly its own bytes, names
// this node as its signer and verifies under this node's identity key; any
// other is ignored. The list may be incomplete and come in any order, so the
// outcome does not depend on the order: a rejection of a version clears the
// node's acceptance of it known only by hash and keeps any acceptance of it
// in the same list from being kept. An acceptance is kept by hash unless the
// version is the vault's first version, a version of the node's chain,
// withdrawn for the node, stored at a depth the chain reaches, or one whose
// invitation holds the managers' acceptance already. Nothing is audited.
func (s *Versions) OwnDecisions(
	ctx context.Context, vaultID ids.VaultID, decisions []artifact.Signed,
) (vault.Handled, error) {
	handled := vault.HandledAs(vault.HandlingIgnored)

	err := s.inUnit(ctx, vaultID, func(ctx context.Context, unit vaultUnit, row *vault.Vault) (afterCommit, error) {
		none := afterCommit{reports: nil, requestLineage: false}

		// A vault this node gave up its seat in records nothing more, its own
		// earlier decisions included.
		if row == nil || !row.RestoredFromBackup || row.Membership == vault.MembershipReplaced {
			return none, nil
		}

		memory, err := s.versions.LoadMemory(ctx, vaultID)
		if err != nil {
			return none, werr.Wrapf(err, "reading the vault under its lock")
		}

		handled, err = unit.takeBack(ctx, memory, decisions)

		return none, err
	})
	if err != nil {
		return vault.Handled{}, werr.Wrapf(err, "taking back the node's own vault decisions")
	}

	return handled, nil
}

func (u vaultUnit) takeBack(
	ctx context.Context, memory vault.Memory, decisions []artifact.Signed,
) (vault.Handled, error) {
	self, err := u.identity.Metadata(ctx)
	if err != nil {
		return vault.Handled{}, werr.Wrapf(err, "reading this signer's identity")
	}

	accepted, rejected := ownVerdicts(decisions, self)
	vaultID := memory.Vault.VaultID

	err = u.leaveOtherVaults(ctx, vaultID, accepted, rejected)
	if err != nil {
		return vault.Handled{}, err
	}

	err = u.clearRejected(ctx, vaultID, rejected)
	if err != nil {
		return vault.Handled{}, err
	}

	for _, hash := range slices.Sorted(maps.Keys(accepted)) {
		if rejected[hash] || !keepsHashOnly(memory, hash) {
			continue
		}

		err = u.keepHashOnly(ctx, memory, hash, accepted[hash])
		if err != nil {
			return vault.Handled{}, err
		}
	}

	return vault.HandledAs(vault.HandlingDecisionsApplied), nil
}

// clearRejected deletes the node's acceptances known only by hash of the
// versions it rejected.
func (u vaultUnit) clearRejected(ctx context.Context, vaultID ids.VaultID, rejected map[string]bool) error {
	for _, hash := range slices.Sorted(maps.Keys(rejected)) {
		_, err := u.records.DeleteHashOnly(ctx, vaultID, hash)
		if err != nil {
			return werr.Wrapf(err, "clearing an acceptance the node rejected")
		}
	}

	return nil
}

// keepHashOnly keeps the node's own acceptance of a version by hash, with
// the version's depth when the node stores it.
func (u vaultUnit) keepHashOnly(
	ctx context.Context, memory vault.Memory, hash string, acceptance artifact.Signed,
) error {
	sequence := null.Null[uint64]{}
	if stored, ok := storedVersion(memory, hash); ok {
		sequence = null.From(stored.Sequence)
	}

	err := u.records.InsertHashOnly(ctx, memory.Vault.VaultID, vault.HashOnly{VaultHash: hash, Sequence: sequence},
		acceptance.Encode(), u.now())
	if err != nil {
		return werr.Wrapf(err, "keeping the node's own acceptance by hash")
	}

	return nil
}

// leaveOtherVaults drops the decisions on a hash the node knows as a version
// of another vault. A decision names a version by its hash alone, so a hub
// could return the node's decision in one vault as one in another; one read
// for the whole frame settles it, and locks nothing of the other vaults. A
// hash the node knows nowhere cannot be placed, and stays.
func (u vaultUnit) leaveOtherVaults(
	ctx context.Context, vaultID ids.VaultID, accepted map[string]artifact.Signed, rejected map[string]bool,
) error {
	hashes := slices.Sorted(maps.Keys(accepted))
	for hash := range rejected {
		if _, both := accepted[hash]; !both {
			hashes = append(hashes, hash)
		}
	}

	others, err := u.versions.HashesOfOtherVaults(ctx, vaultID, hashes)
	if err != nil {
		return werr.Wrapf(err, "reading which decisions are of another vault")
	}

	for _, hash := range others {
		delete(accepted, hash)
		delete(rejected, hash)
	}

	return nil
}

// ownVerdicts sorts the decisions that are this node's own by what they
// decided, by version hash: the acceptances, each kept once as it came, and
// the rejections.
func ownVerdicts(
	decisions []artifact.Signed, self domainsigner.Identity,
) (map[string]artifact.Signed, map[string]bool) {
	accepted := map[string]artifact.Signed{}
	rejected := map[string]bool{}

	for _, decision := range decisions {
		acceptance, ok := ownDecision(decision, self)
		if !ok {
			continue
		}

		if acceptance.Decision == artifacts.DecisionRejected {
			rejected[acceptance.VaultHash] = true
		} else {
			accepted[acceptance.VaultHash] = decision
		}
	}

	return accepted, rejected
}

// ownDecision decodes one decision a hub returned as this node's own and
// reports whether it is: bytes that decode to exactly themselves, a valid
// decision (an acceptance or a rejection), this node as its signer and a
// signature its identity key verifies.
func ownDecision(signed artifact.Signed, self domainsigner.Identity) (*artifacts.VaultAcceptance, bool) {
	acceptance, err := artifacts.DecodeVaultAcceptance(signed.Canonical)
	// The core decoder refuses every encoding but the canonical one today; the
	// comparison keeps the stored bytes the signed ones should that change.
	if err != nil || !bytes.Equal(acceptance.Canonical(), signed.Canonical) {
		return nil, false
	}

	acceptance.IdentitySignature = bytes.Clone(signed.IdentitySignature)

	if acceptance.SignerID != self.SignerID.UUID() || acceptance.Validate() != nil ||
		acceptance.Verify(self.IdentityPublicKey) != nil {
		return nil, false
	}

	return acceptance, true
}

// keepsHashOnly reports whether the node keeps its own acceptance of a
// version by hash: not the vault's first version, not a version of its
// chain, not withdrawn for it, not stored at a depth its chain reaches, and
// not one whose invitation holds the managers' acceptance already.
func keepsHashOnly(memory vault.Memory, hash string) bool {
	if hash == memory.Vault.VaultHash || memory.WithdrawnForNode(hash) {
		return false
	}

	if slices.ContainsFunc(memory.Chain, func(link vault.Version) bool { return link.VaultHash == hash }) {
		return false
	}

	if stored, ok := storedVersion(memory, hash); ok && stored.Sequence <= memory.Vault.FinalSequence {
		return false
	}

	invitation, ok := invitationFor(memory, hash)

	return !ok || invitation.State != vault.InvitationStateAccepted
}
