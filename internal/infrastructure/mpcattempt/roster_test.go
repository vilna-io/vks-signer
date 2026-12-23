package mpcattempt_test

import (
	"bytes"
	"slices"
	"testing"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/mpcattempt"
	"github.com/vilna-io/vks-signer/internal/testutil/factories/fakevault"
)

func TestUsableForRefusesAbandoned(t *testing.T) {
	t.Parallel()

	for _, kind := range account.AttemptKindValues() {
		require.False(t, account.MaterialStateAbandoned.UsableFor(kind),
			"abandoned material was usable for %s", kind)
	}
}

// TestKeyGenerationRosterIsOrderedBySeat pins the party order every
// participant of a key generation derives on its own. cb-mpc addresses
// parties by position, so two nodes that ordered one roster differently would
// fail the protocol with no diagnosable cause.
//
// The order is by seat. In a layout-1 vault a seat is "urn:vks:signer:"
// followed by the signer id, and the canonical text of a UUID sorts as its
// bytes do, so the order is the signer-id order key generation always used.
func TestKeyGenerationRosterIsOrderedBySeat(t *testing.T) {
	t.Parallel()

	t.Run("layout 1 keeps the signer-id order", func(t *testing.T) {
		t.Parallel()

		// Fresh ids every round: the claim is about how any two UUIDs
		// compare, so one fixed roster would prove it for that roster only.
		const rounds = 32

		for range rounds {
			version := *fakevault.Manifest()

			want := make([]ids.SignerID, len(version.Participants))
			for i, participant := range version.Participants {
				want[i] = ids.SignerID(participant.SignerID)
			}

			slices.SortFunc(want, func(a, b ids.SignerID) int {
				left, right := a.UUID(), b.UUID()

				return bytes.Compare(left[:], right[:])
			})

			got, err := mpcattempt.KeyGenerationRoster(version)
			require.NoError(t, err)
			require.Equal(t, want, got)
		}
	})

	t.Run("layout 2 orders by seat, not by signer id", func(t *testing.T) {
		t.Parallel()

		version := seatedVersion()
		require.NoError(t, version.Validate())

		// The seats run opposite to the ids, so the seat order is the
		// reverse of the participants' own order.
		want := make([]ids.SignerID, 0, len(version.Participants))
		for _, participant := range slices.Backward(version.Participants) {
			want = append(want, ids.SignerID(participant.SignerID))
		}

		got, err := mpcattempt.KeyGenerationRoster(version)
		require.NoError(t, err)
		require.Equal(t, want, got)
	})

	t.Run("an invalid version has no order", func(t *testing.T) {
		t.Parallel()

		version := seatedVersion()
		version.Participants[1].Seat = version.Participants[0].Seat

		_, err := mpcattempt.KeyGenerationRoster(version)
		require.ErrorIs(t, err, mpc.ErrManifestMismatch)
	})

	t.Run("key generation runs under the committed version in that order", func(t *testing.T) {
		t.Parallel()

		live := newMPCVault(t)
		manifest := live.account

		var seen []mpc.CreateShareRequest

		execution := capturingExecution(t, live, recordingBackend{
			into: newRecorder(),
			onCreateShareRequest: func(req mpc.CreateShareRequest) {
				seen = append(seen, req)
			},
		})

		_, _, err := execution.RunDKG(t.Context(), mpc.DKGRequest{
			Attempt: live.attempt(account.AttemptKindDKG), Manifest: &manifest,
		})
		require.NoError(t, err)
		require.Len(t, seen, 1)

		want, err := mpcattempt.KeyGenerationRoster(live.vault)
		require.NoError(t, err)

		require.Equal(t, live.vault, seen[0].Version, "key generation did not run under the accepted version")
		require.Equal(t, want, seen[0].Roster)
	})
}

// TestSigningKeepsTheHubsQuorumOrder checks that a signing quorum reaches the
// backend in the order the Hub named it, not sorted by seat: every member of
// the quorum is given the same list, and a node that reordered it would
// disagree with the peers that did not.
func TestSigningKeepsTheHubsQuorumOrder(t *testing.T) {
	t.Parallel()

	live := newMPCVault(t)
	manifest := live.account

	var seen []mpc.SignDigestsRequest

	execution := capturingExecution(t, live, recordingBackend{
		into: newRecorder(),
		onSignDigestsRequest: func(req mpc.SignDigestsRequest) {
			seen = append(seen, req)
		},
	})

	generated, _, err := execution.RunDKG(t.Context(), mpc.DKGRequest{
		Attempt: live.attempt(account.AttemptKindDKG), Manifest: &manifest,
	})
	require.NoError(t, err)

	live.parties[0].bindings.material = generated.Material
	live.parties[0].bindings.material.State = account.MaterialStateActive

	// Party 2 first: the reverse of the seat order of these two.
	quorum := live.quorum(2, 0)

	_, _, err = execution.RunSigning(t.Context(), mpc.SigningRequest{
		Attempt: live.attempt(account.AttemptKindSigning),
		Intent:  live.intent(t, "eip155:11155111", 11155111),
		Quorum:  quorum,
	})
	require.NoError(t, err)
	require.Len(t, seen, 1)

	require.Equal(t, quorum, seen[0].Quorum, "the quorum did not reach the backend in the Hub's order")
	require.Equal(t, live.vault, seen[0].Version, "signing did not run under the account's version")
}

// capturingExecution is doubledExecution over a backend the caller built.
func capturingExecution(t *testing.T, live *mpcVault, backend recordingBackend) *mpcattempt.Execution {
	t.Helper()

	accountKey, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	backend.key = accountKey.PubKey().SerializeUncompressed()

	return mpcattempt.NewExecution(mpcattempt.ExecutionDependencies{
		Backend:  backend,
		Attempts: recordingAttempts{into: backend.into, directory: live.directory},
		Bindings: live.parties[0].bindings,
		Custody:  passthroughCustody{},
		Identity: live.parties[0],
		Chains:   executionChains,
		Now:      live.clock(),
	})
}

// seatedVersion is a valid layout-2 first version whose seats run opposite
// to its signer ids.
func seatedVersion() artifacts.VaultManifest {
	version := *fakevault.Manifest()
	version.Version = artifacts.VaultManifestVersion2
	version.Change = artifacts.ChangeCreated

	seats := []string{
		artifacts.NewSeat(uuid.MustParse("00000000-0000-7000-8000-0000000000f3")),
		artifacts.NewSeat(uuid.MustParse("00000000-0000-7000-8000-0000000000f2")),
		artifacts.NewSeat(uuid.MustParse("00000000-0000-7000-8000-0000000000f1")),
	}

	for i := range version.Participants {
		version.Participants[i].Seat = seats[i]
	}

	return version
}
