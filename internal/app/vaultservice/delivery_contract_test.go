package vaultservice_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/vaultservice"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// The contract this package owes the delivery path.
//
// Every other test here stops at one of the two halves: a decision is
// committed through Decide, or a manifest is received through Announce. The
// signer process reaches the row through the SECOND of those and reads what it
// finds there, so what matters between them is a property neither half can
// state alone — a Hub that re-announces a vault this signer has already
// decided must be answered with the exact row the decision committed, with
// nothing signed, written or appended a second time.
//
// The fakes are this package's own (support_test.go). No database, no process
// and no Hub transport: the seam is a question about bytes and about how many
// times each port was called, and both are decided here.

// A re-announcement hands back the committed decision, byte for byte, and
// costs nothing.
//
// The two counters are the point beside the bytes. A delivery that re-signed
// would still answer with a verifying artifact — a different one every time,
// which a reader would see as one signer changing its mind — so "same bytes"
// is checked together with "no second signature and no second write".
func TestAReannouncedVaultHandsBackTheCommittedDecisionUnchanged(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager, item: invitedVault(t)}
	identity := newTestIdentity(t, manager)
	auditor := &testAuditor{manager: manager}
	service := testNew(t, testDeps{
		auditor:      auditor,
		domainMapper: vaultservice.NewDomainMapper(),
		identity:     identity,
		manager:      manager,
		repo:         repo,
		respMapper:   vaultservice.NewRespMapper(),
		now:          testNow,
	})
	announcements := service.announcements

	_, err := service.Decide(t.Context(), vaultservice.DecideDTO{
		VaultID: repo.item.VaultID.UUID(), Decision: string(vault.DecisionAccepted),
	})
	require.NoError(t, err)

	decided := repo.updated

	delivered, err := announcements.Announce(t.Context(), decided.Manifest)
	require.NoError(t, err)

	require.Equal(t, decided.VaultID, delivered.VaultID, "the announcement minted a second vault")
	require.Equal(t, decided.State, delivered.State)
	require.Equal(t, decided.Acceptance.ArtifactBytes, delivered.Acceptance.ArtifactBytes,
		"the delivery path was handed bytes other than the ones the decision committed")
	require.Equal(t, decided.Acceptance.ArtifactHash, delivered.Acceptance.ArtifactHash)
	require.Equal(t, artifact.Hash(delivered.Acceptance.ArtifactBytes), delivered.Acceptance.ArtifactHash,
		"the stored hash is not over the stored bytes")

	require.Equal(t, 1, identity.signCalls, "the delivery path asked for a second signature")
	require.Equal(t, 1, repo.updateCalls, "the delivery path wrote the decision a second time")
	require.Equal(t, 0, repo.insertCalls, "a manifest this signer already holds was inserted again")
	require.Len(t, auditor.appends, 1, "the delivery path grew the evidence chain")

	// And the bytes are still the pair the wire carries, decodable into a
	// verifying acceptance. Without this the assertions above would hold for
	// two identical strings of nonsense.
	pair, err := artifact.Decode(delivered.Acceptance.ArtifactBytes)
	require.NoError(t, err)

	acceptance, err := artifacts.DecodeVaultAcceptance(pair.Canonical)
	require.NoError(t, err)

	acceptance.IdentitySignature = pair.IdentitySignature
	require.NoError(t, acceptance.Verify(identity.public),
		"the delivered pair does not verify as this signer's own acceptance")
	require.Equal(t, repo.item.VaultHash, acceptance.VaultHash)
}

// Reusing a vault identifier with different bytes must return a typed conflict.
// Otherwise the worker would retry instead of reporting a terminal refusal.
// The manager's committed decision must remain unchanged.
func TestAnAnnouncementContradictingTheStoredVaultOverwritesNothing(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager, item: invitedVault(t)}
	identity := newTestIdentity(t, manager)
	auditor := &testAuditor{manager: manager}
	service := testNew(t, testDeps{
		auditor:      auditor,
		domainMapper: vaultservice.NewDomainMapper(),
		identity:     identity,
		manager:      manager,
		repo:         repo,
		respMapper:   vaultservice.NewRespMapper(),
		now:          testNow,
	})
	announcements := service.announcements

	_, err := service.Decide(t.Context(), vaultservice.DecideDTO{
		VaultID: repo.item.VaultID.UUID(), Decision: string(vault.DecisionAccepted),
	})
	require.NoError(t, err)

	decided := repo.updated

	// Same vault id, revised window: a manifest whose hash the row has never
	// stored, claiming an identity the row already owns.
	contradicting := decided.Manifest
	contradicting.ExpiresAtUnixMs += 60_000

	_, err = announcements.Announce(t.Context(), contradicting)
	require.Error(t, err, "one vault identity was announced twice with different bytes and accepted")
	require.ErrorIs(
		t,
		err,
		errorz.VaultImmutableMismatch,
		"the conflict carries no classification the worker could act on",
	)

	require.Equal(t, vault.StateAccepted, repo.item.State, "a refused announcement moved the row")
	require.Equal(t, decided.Acceptance.ArtifactBytes, repo.item.Acceptance.ArtifactBytes,
		"a refused announcement overwrote the committed decision")
	require.Equal(t, decided.Manifest.Hash(), repo.item.VaultHash,
		"a refused announcement overwrote the stored manifest")

	require.Equal(t, 1, identity.signCalls, "a refused announcement produced a signature")
	require.Equal(t, 1, repo.updateCalls, "a refused announcement wrote the row")
	require.Equal(t, decided.VaultID, repo.item.VaultID,
		"a refused announcement adopted a second row for one identity")
	require.Len(t, auditor.appends, 1, "a refused announcement grew the evidence chain")
}
