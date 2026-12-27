package transferservice_test

import (
	"strings"
	"testing"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/transferservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// The first look places the held state by the version of the account's
// manifest and the certificate by its own version on the node's chain: a
// certificate of an earlier version is history whatever its key epoch, one
// of the same or a later version at a greater key epoch is taken, and a held
// state whose version is off the chain is superseded by nothing.
func TestTheFirstLookPlacesBothStatesOnTheChain(t *testing.T) {
	t.Parallel()

	first, second := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	row := &vault.Vault{
		VaultID: ids.VaultID(uuid.Must(uuid.NewV7())), State: vault.StateAccepted, VaultHash: first,
		Membership: vault.MembershipMember, FinalSequence: 1,
	}
	zero, onChain := vault.VersionZero(row)
	require.True(t, onChain)

	later := vault.Version{
		VaultID: row.VaultID, VaultHash: second, Sequence: 1, PreviousVaultHash: first,
		Status: vault.VersionStatusFinal,
	}
	memory := vault.Memory{Vault: row, Chain: []vault.Version{zero, later}, Versions: []vault.Version{later}}

	index, onChain := memory.ChainIndex(second)
	require.True(t, onChain)
	require.Equal(t, 1, index, "the memory is not a chain of two versions")

	held := func(vaultHash string, keyEpoch int64) *account.Account {
		return &account.Account{
			AccountID: ids.AccountID(uuid.Must(uuid.NewV7())), VaultID: row.VaultID, KeyEpoch: keyEpoch,
			State:                 account.StateActive,
			Manifest:              artifacts.AccountManifest{VaultHash: vaultHash, KeyEpoch: uint64(keyEpoch)},
			ActiveCertificateHash: null.From(strings.Repeat("c", 64)),
		}
	}
	certificate := func(vaultHash string, keyEpoch uint64) *artifacts.AccountCertificate {
		return &artifacts.AccountCertificate{VaultHash: vaultHash, KeyEpoch: keyEpoch}
	}

	cases := []struct {
		name        string
		held        *account.Account
		certificate *artifacts.AccountCertificate
		takes       bool
	}{
		{"an earlier version at a greater key epoch", held(second, 2), certificate(first, 3), false},
		{"the same version at a greater key epoch", held(second, 2), certificate(second, 3), true},
		{"a later version at a greater key epoch", held(first, 2), certificate(second, 3), true},
		{"a held version off the chain", held("sha256:"+strings.Repeat("d", 64), 2), certificate(second, 3), false},
	}

	for _, tc := range cases {
		require.Equal(t, tc.takes, transferservice.FirstLookSupersedes(memory, tc.held, tc.certificate), tc.name)
	}
}
