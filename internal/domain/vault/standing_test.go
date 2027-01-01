package vault_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// A version's standing is read from the chain the node stores: its current
// final version, every version below it on the chain (also for a vault the
// node joined above its first version), a version that may still become
// final above it, and every other version it knows. A chain it does not
// understand places no version.
func TestStandingOnTheNodesChain(t *testing.T) {
	t.Parallel()

	chain := newTransferChain(t)
	member := chainMemory(chain.v0, chain.v1)
	joined := joinedMemory(chain.v0, chain.v1, chain.v2)
	broken := chainMemory(chain.v0, chain.v1)
	broken.Vault.FinalSequence = 2

	cases := []struct {
		name   string
		memory vault.Memory
		hash   string
		want   vault.Standing
	}{
		{"the current final version", member, chain.v1.Hash(), vault.StandingCurrent},
		{"the first version below the current one", member, chain.v0.Hash(), vault.StandingLeft},
		{"a version two below a joined node's current one", joined, chain.v0.Hash(), vault.StandingLeft},
		{"the version below a joined node's current one", joined, chain.v1.Hash(), vault.StandingLeft},
		{"a hash the node does not know", member, hashOf("unknown"), vault.StandingNotYet},
		{"a pending version above the current one", proposed(member, chain.v2, vault.VersionStatusPending),
			chain.v2.Hash(), vault.StandingNotYet},
		{"a withdrawn version above the current one", proposed(member, chain.v2, vault.VersionStatusWithdrawn),
			chain.v2.Hash(), vault.StandingOffChain},
		{"a pending version at the current depth", proposed(member, sibling(chain.v1), vault.VersionStatusPending),
			sibling(chain.v1).Hash(), vault.StandingOffChain},
		{"the current version of a chain not understood", broken, chain.v1.Hash(), vault.StandingNotYet},
		{"a version of a vault not on the chain", joiningMemory(chain.v0), chain.v0.Hash(), vault.StandingNotYet},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tc.want, tc.memory.Standing(tc.hash))
		})
	}
}
