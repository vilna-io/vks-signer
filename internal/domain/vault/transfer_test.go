package vault_test

import (
	"testing"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/identity"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// transferChain is a vault of three seats whose chain replaces one holder at
// each step: v0 (A, B, C), v1 (A, B, N) with N on C's seat, v2 (A, N2, N)
// with N2 on B's seat.
type transferChain struct {
	cast       *cast
	v0, v1, v2 artifacts.VaultManifest
	seatB      string
	seatC      string
}

func newTransferChain(t *testing.T) transferChain {
	t.Helper()

	who := newCast(t)
	v0 := who.first(t, threshold(2, holderA, holderB, holderC), holderA, holderB, holderC)
	seatB, seatC := seatOf(t, v0, holderB), seatOf(t, v0, holderC)
	v1 := valid(t, v0, seats{seatC: who.member(newcomerD)})
	v2 := valid(t, v1, seats{seatB: who.member(newcomerE)})

	return transferChain{cast: who, v0: v0, v1: v1, v2: v2, seatB: seatB, seatC: seatC}
}

// currentOf is the node's current final version of a memory that must have one.
func currentOf(t *testing.T, memory vault.Memory) vault.Version {
	t.Helper()

	current, ok := memory.CurrentFinal()
	require.True(t, ok, "the fixture must have a current final version")

	return current
}

// withoutRemoved is memory with the signer taken off its removed list, so a
// case judges one rule alone.
func withoutRemoved(memory vault.Memory, id string) vault.Memory {
	kept := make([]vault.RemovedParticipant, 0, len(memory.Removed))
	for _, removed := range memory.Removed {
		if removed.SignerID != ids.SignerID(signer(id)) {
			kept = append(kept, removed)
		}
	}

	memory.Removed = kept

	return memory
}

// A new holder of a seat is eligible only when it holds that seat, and no
// other, without a gap from the version it joined it in up to the target, and
// no version removed it.
func TestEligibleNewHolder(t *testing.T) {
	t.Parallel()

	chain := newTransferChain(t)

	t.Run("the new holder of a seat at the version it joined it in", func(t *testing.T) {
		t.Parallel()

		memory := chainMemory(chain.v0, chain.v1)
		require.True(t, memory.EligibleNewHolder(currentOf(t, memory), chain.seatC))
	})

	t.Run("the same holder one version later", func(t *testing.T) {
		t.Parallel()

		memory := chainMemory(chain.v0, chain.v1, chain.v2)
		require.True(t, memory.EligibleNewHolder(currentOf(t, memory), chain.seatC))
	})

	t.Run("a second new holder at the latest version", func(t *testing.T) {
		t.Parallel()

		memory := chainMemory(chain.v0, chain.v1, chain.v2)
		require.True(t, memory.EligibleNewHolder(currentOf(t, memory), chain.seatB))
	})

	t.Run("a holder that held another seat earlier", func(t *testing.T) {
		t.Parallel()

		moved := valid(t, chain.v1, seats{chain.seatB: chain.cast.member(holderC)})
		memory := withoutRemoved(chainMemory(chain.v0, chain.v1, moved), holderC)
		require.False(t, memory.EligibleNewHolder(currentOf(t, memory), chain.seatB))
	})

	t.Run("a holder that left its seat and came back", func(t *testing.T) {
		t.Parallel()

		back := valid(t, chain.v1, seats{chain.seatC: chain.cast.member(holderC)})
		memory := withoutRemoved(chainMemory(chain.v0, chain.v1, back), holderC)
		require.False(t, memory.EligibleNewHolder(currentOf(t, memory), chain.seatC))
	})

	t.Run("a removed holder", func(t *testing.T) {
		t.Parallel()

		memory := chainMemory(chain.v0, chain.v1, chain.v2)
		memory.Removed = append(memory.Removed, vault.RemovedParticipant{
			SignerID:           ids.SignerID(signer(newcomerE)),
			RemovedByVaultHash: chain.v2.Hash(),
		})
		require.False(t, memory.EligibleNewHolder(currentOf(t, memory), chain.seatB))
	})

	t.Run("a seat the version does not have", func(t *testing.T) {
		t.Parallel()

		memory := chainMemory(chain.v0, chain.v1, chain.v2)
		require.False(t, memory.EligibleNewHolder(currentOf(t, memory), "no-such-seat"))
		require.False(t, memory.EligibleNewHolder(currentOf(t, memory), ""))
	})

	t.Run("a holder still on the seat after the target's depth", func(t *testing.T) {
		t.Parallel()

		memory := chainMemory(chain.v0, chain.v1, chain.v2)
		require.False(t, memory.EligibleNewHolder(memory.Chain[1], chain.seatC))
	})

	t.Run("a target deeper than the chain", func(t *testing.T) {
		t.Parallel()

		memory := chainMemory(chain.v0, chain.v1)
		require.False(t, memory.EligibleNewHolder(finalVersion(chain.v2), chain.seatB))
	})

	t.Run("a sibling of the chain's version at its depth", func(t *testing.T) {
		t.Parallel()

		memory := chainMemory(chain.v0, chain.v1)
		other := storedVersion(sibling(chain.v1), vault.VersionStatusPending)
		memory.Versions = append(memory.Versions, other)
		require.True(t, memory.EligibleNewHolder(currentOf(t, memory), chain.seatC),
			"the chain's own version seats the same holder")
		require.False(t, memory.EligibleNewHolder(other, chain.seatC))
	})

	t.Run("a chain the memory does not understand", func(t *testing.T) {
		t.Parallel()

		memory := chainMemory(chain.v0, chain.v1)
		target := currentOf(t, memory)
		row := *memory.Vault
		row.FinalSequence = 2
		memory.Vault = &row
		require.False(t, memory.EligibleNewHolder(target, chain.seatC))
	})
}

// Every version of the chain has its depth as its index; a version stored
// beside the chain is not on it.
func TestChainIndex(t *testing.T) {
	t.Parallel()

	chain := newTransferChain(t)
	memory := chainMemory(chain.v0, chain.v1, chain.v2)
	withdrawn := storedVersion(sibling(chain.v2), vault.VersionStatusWithdrawn)
	memory.Versions = append(memory.Versions, withdrawn)

	for want, manifest := range []artifacts.VaultManifest{chain.v0, chain.v1, chain.v2} {
		index, ok := memory.ChainIndex(manifest.Hash())
		require.True(t, ok)
		require.Equal(t, want, index)
	}

	_, ok := memory.ChainIndex(withdrawn.VaultHash)
	require.False(t, ok, "a withdrawn version is not on the chain")

	_, ok = memory.ChainIndex("sha256:unknown")
	require.False(t, ok, "an unknown hash is not on the chain")
}

// The state of a transfer's target version, judged on the node's memory of
// the vault: only the current final version with no removed participant is
// current; a version that may still become final is not yet; everything the
// node left behind or can no longer accept is not current.
func TestTargetState(t *testing.T) {
	t.Parallel()

	chain := newTransferChain(t)

	atV1 := func() vault.Memory { return chainMemory(chain.v0, chain.v1) }
	atV2 := func() vault.Memory { return chainMemory(chain.v0, chain.v1, chain.v2) }
	beside := func(memory vault.Memory, version vault.Version) vault.Memory {
		memory.Versions = append(memory.Versions, version)

		return memory
	}

	withdrawn := storedVersion(chain.v2, vault.VersionStatusWithdrawn)
	withdrawn.WithdrawalCause = null.From(vault.WithdrawalCauseRejected)
	ownRejection := storedVersion(chain.v2, vault.VersionStatusWithdrawn)
	ownRejection.WithdrawalCause = null.From(vault.WithdrawalCauseOwnRejection)

	revoked := beside(atV1(), storedVersion(chain.v2, vault.VersionStatusPending))
	revoked.Invitations = append(revoked.Invitations, vault.Invitation{
		VaultID:    ids.VaultID(chain.v2.VaultID),
		VaultHash:  chain.v2.Hash(),
		Kind:       vault.InvitationKindReplacement,
		State:      vault.InvitationStateAccepted,
		Manager:    &vault.StoredAcceptance{},
		Revocation: &vault.StoredAcceptance{},
	})

	removedHolder := atV1()
	removedHolder.Removed = append(removedHolder.Removed, vault.RemovedParticipant{
		SignerID:           ids.SignerID(signer(holderA)),
		RemovedByVaultHash: chain.v1.Hash(),
	})

	joining := atV1()
	row := *joining.Vault
	row.State = vault.StateJoining
	joining.Vault = &row

	cases := []struct {
		name   string
		memory vault.Memory
		hash   string
		want   vault.TargetState
	}{
		{"an unknown hash", atV1(), "sha256:unknown", vault.TargetStateNotYet},
		{"a later version not final yet", beside(atV1(), storedVersion(chain.v2, vault.VersionStatusPending)),
			chain.v2.Hash(), vault.TargetStateNotYet},
		{"the current final version", atV1(), chain.v1.Hash(), vault.TargetStateCurrent},
		{"the latest current final version", atV2(), chain.v2.Hash(), vault.TargetStateCurrent},
		{"a version the chain left", atV2(), chain.v1.Hash(), vault.TargetStateNotCurrent},
		{"the first version the chain left", atV2(), chain.v0.Hash(), vault.TargetStateNotCurrent},
		{"a withdrawn later version", beside(atV1(), withdrawn), chain.v2.Hash(), vault.TargetStateNotCurrent},
		{
			"a later version the node rejected",
			beside(atV1(), ownRejection),
			chain.v2.Hash(),
			vault.TargetStateNotCurrent,
		},
		{"a later version whose acceptance was revoked", revoked, chain.v2.Hash(), vault.TargetStateNotCurrent},
		{"another version at the current depth",
			beside(atV1(), storedVersion(sibling(chain.v1), vault.VersionStatusPending)),
			sibling(chain.v1).Hash(), vault.TargetStateNotCurrent},
		{"the current final version naming a removed participant", removedHolder, chain.v1.Hash(),
			vault.TargetStateNotCurrent},
		{"a joining vault's first version", joining, chain.v0.Hash(), vault.TargetStateNotYet},
		{"a joining vault's later version", joining, chain.v1.Hash(), vault.TargetStateNotYet},
		{"a joining vault's unknown hash", joining, "sha256:unknown", vault.TargetStateNotYet},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tc.want, tc.memory.TargetState(tc.hash))
		})
	}
}

// The holders' identity keys of a version, read as the proofs of a spent key
// epoch are judged against them: from the certificate's key attestations
// under a first version, from the verified acceptances of the stored entry
// under a later version, and the node's own key in every case. A certificate
// of any other format gives none.
func TestHolderKeysReadsEachHoldersKeyFromItsSource(t *testing.T) {
	t.Parallel()

	chain := newTransferChain(t)
	who := chain.cast
	first := chainMemory(chain.v0).Chain[0]
	self := ids.SignerID(signer(holderC))
	selfKey := who.pubs[signer(holderC)]

	keysOf := func(holders ...string) map[uuid.UUID]identity.PublicKey {
		keys := make(map[uuid.UUID]identity.PublicKey, len(holders))
		for _, holder := range holders {
			keys[signer(holder)] = who.pubs[signer(holder)]
		}

		return keys
	}

	t.Run("a first version under its certificate", func(t *testing.T) {
		t.Parallel()

		certificate := &artifacts.AccountCertificate{
			Version:   artifacts.AccountCertificateVersion2,
			VaultHash: chain.v0.Hash(),
			KeyAttestations: []*artifacts.KeyAttestation{
				{SignerID: signer(holderA), IdentityPublicKey: who.pubs[signer(holderA)]},
				{SignerID: signer(holderB), IdentityPublicKey: who.pubs[signer(holderB)]},
				nil,
			},
		}

		keys, err := vault.HolderKeys(first, certificate, self, selfKey)
		require.NoError(t, err)
		require.Equal(t, keysOf(holderA, holderB, holderC), keys)
	})

	t.Run("a first version under a certificate of another format", func(t *testing.T) {
		t.Parallel()

		for _, format := range []uint64{0, artifacts.AccountCertificateVersion2 - 1, artifacts.AccountCertificateVersion2 + 1} {
			certificate := &artifacts.AccountCertificate{
				Version:   format,
				VaultHash: chain.v0.Hash(),
				KeyAttestations: []*artifacts.KeyAttestation{
					{SignerID: signer(holderA), IdentityPublicKey: who.pubs[signer(holderA)]},
					{SignerID: signer(holderB), IdentityPublicKey: who.pubs[signer(holderB)]},
				},
			}

			_, err := vault.HolderKeys(first, certificate, self, selfKey)
			require.ErrorIsf(t, err, errorz.BackendFailure, "a certificate of format %d gave holder keys", format)
		}
	})

	t.Run("a first version without a certificate made under it", func(t *testing.T) {
		t.Parallel()

		_, err := vault.HolderKeys(first, nil, self, selfKey)
		require.ErrorIs(t, err, errorz.BackendFailure)

		other := &artifacts.AccountCertificate{
			Version:   artifacts.AccountCertificateVersion2,
			VaultHash: chain.v1.Hash(),
		}
		_, err = vault.HolderKeys(first, other, self, selfKey)
		require.ErrorIs(t, err, errorz.BackendFailure)
	})

	t.Run("a later version", func(t *testing.T) {
		t.Parallel()

		later := finalVersion(chain.v1)
		entry := who.entry(t, chain.v1)
		later.Entry = &entry

		keys, err := vault.HolderKeys(later, nil, self, selfKey)
		require.NoError(t, err)
		require.Equal(t, keysOf(holderA, holderB, newcomerD, holderC), keys)
	})

	t.Run("a later version stored without its entry", func(t *testing.T) {
		t.Parallel()

		later := finalVersion(chain.v1)
		later.Entry = nil

		_, err := vault.HolderKeys(later, nil, self, selfKey)
		require.ErrorIs(t, err, errorz.StorageFailure)
	})

	t.Run("a later version whose acceptances do not verify", func(t *testing.T) {
		t.Parallel()

		later := finalVersion(chain.v1)
		entry := who.entry(t, chain.v1)
		entry.Acceptances[0].IdentityPublicKey = who.pubs[signer(fifthHolder)]
		later.Entry = &entry

		_, err := vault.HolderKeys(later, nil, self, selfKey)
		require.ErrorIs(t, err, errorz.StorageFailure)
	})
}
