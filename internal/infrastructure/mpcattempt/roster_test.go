package mpcattempt_test

import (
	"bytes"
	"slices"
	"testing"
	"time"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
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

// TestAnAccountSignsUnderItsOwnVersionAfterALaterVersionIsFinal checks that
// an account keeps working under the vault version its manifest names once a
// later version becomes final: its key was generated while the first version
// was current, and a signature runs under the version the account names. A
// vault the node joined through a later version authorises the same way.
func TestAnAccountSignsUnderItsOwnVersionAfterALaterVersionIsFinal(t *testing.T) {
	t.Parallel()

	for _, state := range []vault.State{vault.StateAccepted, vault.StateJoined} {
		for _, names := range []string{"first", "later"} {
			t.Run(string(state)+" vault, account of the "+names+" version", func(t *testing.T) {
				t.Parallel()

				live := newMPCVault(t)

				var (
					created []mpc.CreateShareRequest
					signed  []mpc.SignDigestsRequest
				)

				execution := capturingExecution(t, live, recordingBackend{
					into: newRecorder(),
					onCreateShareRequest: func(req mpc.CreateShareRequest) {
						created = append(created, req)
					},
					onSignDigestsRequest: func(req mpc.SignDigestsRequest) {
						signed = append(signed, req)
					},
				})

				manifest := live.account

				generated, _, err := execution.RunDKG(t.Context(), mpc.DKGRequest{
					Attempt: live.attempt(account.AttemptKindDKG), Manifest: &manifest,
				})
				require.NoError(t, err)

				live.parties[0].bindings.material = generated.Material
				live.parties[0].bindings.material.State = account.MaterialStateActive

				live.parties[0].bindings.vault.State = state
				later := live.laterVersion(t, vault.VersionStatusFinal)

				want := live.vault
				if names == "later" {
					want = later.Manifest
					live.nameVersion(t, later.VaultHash)
				}

				_, _, err = execution.RunSigning(t.Context(), mpc.SigningRequest{
					Attempt: live.attempt(account.AttemptKindSigning),
					Intent:  live.intent(t, "eip155:11155111", 11155111),
					Quorum:  live.quorum(0, 1),
				})
				require.NoError(t, err)

				require.Len(t, created, 1)
				require.Len(t, signed, 1)
				require.Equal(t, live.vault, created[0].Version, "key generation did not run under the current version")
				require.Equal(t, want, signed[0].Version, "signing did not run under the account's version")
			})
		}
	}
}

// TestAnAccountNamingAVersionOffTheChainAuthorisesNothing checks that an
// account whose manifest names a vault version off the node's chain is
// refused before any peer is resolved, and with exactly the answer an
// account naming a vault hash the node never stored gets: the Hub learns
// nothing from the refusal about what the node holds.
func TestAnAccountNamingAVersionOffTheChainAuthorisesNothing(t *testing.T) {
	t.Parallel()

	refusal := func(t *testing.T, live *mpcVault) error {
		t.Helper()

		order := newRecorder()
		adopted := live.attempt(account.AttemptKindActivation)

		execution := mpcattempt.NewExecution(mpcattempt.ExecutionDependencies{
			Backend:  recordingBackend{into: order, key: nil},
			Attempts: recordingAttempts{into: order, directory: live.directory},
			Bindings: live.parties[0].bindings,
			Custody:  passthroughCustody{},
			Identity: live.parties[0],
			Chains:   executionChains,
			Now:      live.clock(),
		})

		_, _, err := execution.RunActivationSelfTest(t.Context(), mpc.ActivationRequest{
			Attempt: adopted, Challenge: live.challenge(adopted, otherKey(t)), Quorum: live.quorum(0, 1),
		})
		require.ErrorIs(t, err, mpc.ErrManifestMismatch)
		require.Empty(t, order.taken(), "a refused account resolved peers or started computing")

		return err
	}

	unknown := newMPCVault(t)
	unknown.parties[0].bindings.vault = nil
	unknown.nameVersion(t, driftedHash)

	want := refusal(t, unknown).Error()

	cases := map[string]func(t *testing.T, live *mpcVault){}

	for _, status := range vault.VersionStatusValues() {
		if status == vault.VersionStatusFinal {
			continue
		}

		cases["a later version that is "+string(status)] = func(t *testing.T, live *mpcVault) {
			t.Helper()

			live.nameVersion(t, live.laterVersion(t, status).VaultHash)
		}
	}

	for _, state := range vault.StateValues() {
		if state == vault.StateAccepted || state == vault.StateJoined {
			continue
		}

		cases["the first version of a vault that is "+string(state)] = func(_ *testing.T, live *mpcVault) {
			live.parties[0].bindings.vault.State = state
		}
	}

	cases["a final version of another vault"] = func(t *testing.T, live *mpcVault) {
		t.Helper()

		later := live.laterVersion(t, vault.VersionStatusFinal)
		later.VaultID = ids.VaultID(uuid.New())
		live.parties[0].bindings.later[later.VaultHash] = later
		live.nameVersion(t, later.VaultHash)
	}

	for name, bend := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			live := newMPCVault(t)
			live.accountID = unknown.accountID
			live.account.AccountID = unknown.accountID.UUID()
			live.nameVersion(t, live.vault.Hash())

			bend(t, live)

			require.Equal(t, want, refusal(t, live).Error(),
				"the refusal differs from the one for a vault hash the node never stored")
		})
	}
}

// laterVersion stores, on every party, version 1 of the vault in a status:
// the same holders in the same seats, so its roster is the first version's.
func (v *mpcVault) laterVersion(t *testing.T, status vault.VersionStatus) vault.Version {
	t.Helper()

	manifest := v.vault
	manifest.Version = artifacts.VaultManifestVersion2
	manifest.Sequence = 1
	manifest.PreviousVaultHash = v.vault.Hash()
	manifest.Change = artifacts.ChangeReplacement
	manifest.Participants = slices.Clone(v.vault.Participants)

	// A successor keeps the seats of the version it follows: a first version
	// of the first layout derives each holder's seat from its signer id, and
	// one that names seats keeps them.
	for i := range manifest.Participants {
		if manifest.Participants[i].Seat == "" {
			manifest.Participants[i].Seat = artifacts.PartyName(manifest.Participants[i].SignerID)
		}
	}

	require.NoError(t, manifest.Validate())

	version := vault.Version{
		VaultID: v.vaultID, VaultHash: manifest.Hash(), Sequence: 1,
		PreviousVaultHash: manifest.PreviousVaultHash, Manifest: manifest, Status: status,
		ExpiresAt: time.UnixMilli(manifest.ExpiresAtUnixMs).UTC(), ReceivedAt: v.now, StatusAt: v.now,
	}

	for _, party := range v.parties {
		party.bindings.later[version.VaultHash] = version

		if status == vault.VersionStatusFinal {
			party.bindings.vault.FinalSequence = version.Sequence
		}
	}

	return version
}

// nameVersion makes the one account these ceremonies run for name the vault
// version with the hash, on every party.
func (v *mpcVault) nameVersion(t *testing.T, vaultHash string) {
	t.Helper()

	v.account.VaultHash = vaultHash
	require.NoError(t, v.account.Validate())

	for _, party := range v.parties {
		party.bindings.account = v.storedAccount(t)
	}
}

// switchAccount moves the account, on every party, to its state at key epoch
// 1 under the vault's final version 1, as a switch to a later certificate
// leaves it: the account manifest names that version and party 0's share is
// of key epoch 1. It returns the version.
func (v *mpcVault) switchAccount(t *testing.T) artifacts.VaultManifest {
	t.Helper()

	var target vault.Version

	for _, version := range v.parties[0].bindings.later {
		if version.Sequence == 1 && version.Status == vault.VersionStatusFinal {
			target = version
		}
	}

	require.Equal(t, uint64(1), target.Sequence, "the vault holds no final version 1 to switch to")

	v.account.KeyEpoch = 1
	v.nameVersion(t, target.VaultHash)
	v.parties[0].bindings.material.KeyEpoch = 1

	return target.Manifest
}

// signingAt is a signing attempt of the account at the key epoch, over an
// intent naming the manifest hash and the key epoch.
func (v *mpcVault) signingAt(
	t *testing.T, keyEpoch int64, manifestHash string, quorum []ids.SignerID,
) mpc.SigningRequest {
	t.Helper()

	adopted := v.attempt(account.AttemptKindSigning)
	adopted.KeyEpoch = keyEpoch

	intent := v.intent(t, "eip155:11155111", 11155111)
	intent.KeyEpoch = uint64(keyEpoch)
	intent.AccountManifestHash = manifestHash

	return mpc.SigningRequest{Attempt: adopted, Intent: intent, Quorum: quorum}
}

// TestASigningAttemptOfThePreviousStateOpensNoShare checks that a signing
// attempt adopted at the key epoch the account left is refused as a
// manifest mismatch before the share is opened, any peer is resolved or
// anything is computed.
func TestASigningAttemptOfThePreviousStateOpensNoShare(t *testing.T) {
	t.Parallel()

	live := newMPCVault(t)
	party := newSessionParty(t, live)
	party.generate(t)

	newcomer := newMPCParty(t)
	live.directory.parties = append(live.directory.parties, newcomer)
	live.replace(t, 1, newcomer)

	previous := live.accountManifestHash()
	live.switchAccount(t)
	party.reset()

	_, _, err := party.execution.RunSigning(t.Context(), live.signingAt(t, 0, previous, live.quorum(0, 2)))
	require.ErrorIs(t, err, mpc.ErrManifestMismatch)
	require.Zero(t, party.opens.Load(), "a signing attempt of the previous state opened the share")
	require.Zero(t, party.lookups.Load(), "a signing attempt of the previous state resolved its peers")
	require.Empty(t, party.order.taken(), "a signing attempt of the previous state started computing")
}

// TestTheSessionNamesPartiesByTheNewVersion checks that a signing attempt of
// an account that moved to a later version runs with the seats and holders
// of that version: the holder that took the replaced seat is admitted beside
// the holders that kept theirs, the holder that left is refused, and the
// signature runs under the later version.
func TestTheSessionNamesPartiesByTheNewVersion(t *testing.T) {
	t.Parallel()

	live := newMPCVault(t)
	party := newSessionParty(t, live)
	party.generate(t)

	newcomer := newMPCParty(t)
	live.directory.parties = append(live.directory.parties, newcomer)
	live.replace(t, 2, newcomer)

	target := live.switchAccount(t)

	cases := []struct {
		name    string
		members []ids.SignerID
		admits  bool
	}{
		{"the holder that took the replaced seat", []ids.SignerID{live.parties[0].signerID, newcomer.signerID}, true},
		{"two holders that kept their seats", live.quorum(0, 1), true},
		{"the holder that was replaced", live.quorum(0, 2), false},
	}

	for _, tc := range cases {
		party.reset()

		_, _, err := party.execution.RunSigning(t.Context(),
			live.signingAt(t, 1, live.accountManifestHash(), tc.members))
		if !tc.admits {
			requireUntrusted(t, party, err)

			continue
		}

		require.NoError(t, err, "%s were refused", tc.name)
		require.Positive(t, party.lookups.Load(), "%s never resolved its peers", tc.name)
		require.Equal(t, []artifacts.VaultManifest{target}, *party.signedAs,
			"%s did not sign under the account's later version", tc.name)
	}
}
