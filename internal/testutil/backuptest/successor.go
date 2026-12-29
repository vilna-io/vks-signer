package backuptest

import (
	"bytes"
	"slices"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// Successor is the second-layout version that follows previous with the
// seat of replaces given to newcomer, every other seat kept by its holder in
// keep, and the access rule kept by seat. Every participant of the new
// version signs its acceptance with its own identity, so the entry passes
// VerifyAcceptances.
//
// previous must be a version the kept holders hold: FirstVersion, or an
// earlier Successor they were seated in. Every holder of the new version
// then knows the lineage from the vault's first version up to it, and the
// newcomer alone is invited on the lineage up to previous, through which
// StoreFinalSuccessor joins it to the vault. Seats can be replaced in a row
// this way, the same seat included.
func Successor(
	t pgtest.Setup, previous artifacts.VaultManifest, keep []Party, newcomer Party, replaces ids.SignerID,
) artifacts.LineageEntry {
	t.Helper()

	require.NotEmpty(t, keep, "a successor keeps at least one holder")

	base, held := keep[0].lineages.lineageOf(previous.Hash())
	require.True(t, held, "party %s does not hold the version the successor follows", keep[0].ID)

	instant := now(t)
	next := artifacts.VaultManifest{
		Version:           artifacts.VaultManifestVersion2,
		VaultID:           previous.VaultID,
		Sequence:          previous.Sequence + 1,
		PreviousVaultHash: previous.Hash(),
		Change:            artifacts.ChangeReplacement,
		Participants:      nil,
		AccessRule:        replacedRule(previous.AccessRule, replaces, newcomer.ID),
		CreatedAtUnixMs:   instant.UnixMilli(),
		ExpiresAtUnixMs:   instant.Add(versionWindow).UnixMilli(),
	}

	holders := make([]Party, 0, len(previous.Participants))

	for _, held := range previous.Participants {
		seat, ok := previous.SeatOf(held.SignerID)
		require.True(t, ok)

		holder := newcomer
		if ids.SignerID(held.SignerID) != replaces {
			holder = partyOf(t, keep, ids.SignerID(held.SignerID))
		}

		holders = append(holders, holder)
		next.Participants = append(next.Participants, holder.participant(seat))
	}

	slices.SortFunc(next.Participants, func(a, b artifacts.Participant) int {
		return bytes.Compare(a.SignerID[:], b.SignerID[:])
	})
	slices.SortFunc(holders, func(a, b Party) int { return compareSigners(a.ID, b.ID) })

	require.NoError(t, next.Validate())
	require.NoError(t, artifacts.CheckSuccessor(previous, next))

	entry := artifacts.LineageEntry{Manifest: next, Acceptances: nil}

	for _, holder := range holders {
		entry.Acceptances = append(entry.Acceptances, vaultAcceptance(t, holder, next.Hash(), instant.UnixMilli()))
	}

	require.NoError(t, entry.VerifyAcceptances())

	lineage := append(slices.Clone(base), entry)
	require.NoError(t, artifacts.VerifyLineage(lineage))

	for _, holder := range holders {
		holder.lineages.hold(lineage)
	}

	newcomer.lineages.invite(next.Hash(), base)

	return entry
}

// replacedRule is rule with replaced named newcomer, each list kept sorted.
func replacedRule(rule accessrule.Rule, replaced, newcomer ids.SignerID) accessrule.Rule {
	swap := func(members []accessrule.SignerID) []accessrule.SignerID {
		if members == nil {
			return nil
		}

		swapped := make([]accessrule.SignerID, 0, len(members))
		for _, member := range members {
			if member == replaced.UUID() {
				member = newcomer.UUID()
			}

			swapped = append(swapped, member)
		}

		slices.SortFunc(swapped, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })

		return swapped
	}

	return accessrule.Rule{Required: swap(rule.Required), Optional: swap(rule.Optional), Threshold: rule.Threshold}
}

// vaultAcceptance is party's managers' acceptance of the version with
// vaultHash, signed by the party's API custodian as the API process signs a
// manager decision.
func vaultAcceptance(t pgtest.Setup, party Party, vaultHash string, atUnixMs int64) artifacts.SignedVaultDecision {
	t.Helper()

	return vaultDecision(t, party, vaultHash, artifacts.DecisionAccepted, atUnixMs)
}

// vaultDecision is party's managers' decision on the version with
// vaultHash, signed by the party's API custodian.
func vaultDecision(
	t pgtest.Setup, party Party, vaultHash string, decision artifacts.Decision, atUnixMs int64,
) artifacts.SignedVaultDecision {
	t.Helper()

	acceptance := &artifacts.VaultAcceptance{
		Version:           artifacts.VaultAcceptanceVersion,
		VaultHash:         vaultHash,
		SignerID:          party.ID.UUID(),
		Decision:          decision,
		DecidedAtUnixMs:   atUnixMs,
		IdentitySignature: nil,
	}

	signature, err := party.decisions.SignVaultDecisionCanonical(
		t.Context(), domainsigner.VaultDecisionCanonical(acceptance.Canonical()))
	require.NoError(t, err)

	acceptance.IdentitySignature = signature

	return artifacts.SignedVaultDecision{Acceptance: acceptance, IdentityPublicKey: party.Identity.IdentityPublicKey}
}
