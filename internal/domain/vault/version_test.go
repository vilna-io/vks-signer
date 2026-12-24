package vault_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// The first version of a vault is the vault row itself. It is on the node's
// chain only when the managers accepted it or the node joined the vault
// through a later version; every other state leaves it off the chain.
func TestVersionZeroIsOnTheChainOnlyForAnAcceptedOrJoinedVault(t *testing.T) {
	t.Parallel()

	cases := []struct {
		state   vault.State
		onChain bool
		status  vault.VersionStatus
		cause   vault.WithdrawalCause
		entry   bool
	}{
		{vault.StateInvited, false, vault.VersionStatusPending, "", false},
		{vault.StateAccepted, true, vault.VersionStatusFinal, "", true},
		{vault.StateRejected, false, vault.VersionStatusWithdrawn, vault.WithdrawalCauseRejected, false},
		{vault.StateExpired, false, vault.VersionStatusExpiredOnly, "", false},
		{vault.StateJoining, false, vault.VersionStatusProvisional, "", true},
		{vault.StateJoined, true, vault.VersionStatusFinal, "", true},
	}
	require.Len(t, cases, len(vault.StateValues()), "every vault state has its own case")

	for _, tc := range cases {
		t.Run(string(tc.state), func(t *testing.T) {
			t.Parallel()

			row := firstVersionRow(tc.state)

			version, onChain := vault.VersionZero(row)

			require.Equal(t, tc.onChain, onChain)
			require.Equal(t, row.VaultID, version.VaultID)
			require.Equal(t, row.VaultHash, version.VaultHash)
			require.Zero(t, version.Sequence)
			require.Empty(t, version.PreviousVaultHash)
			require.Equal(t, row.Manifest, version.Manifest)
			require.Equal(t, tc.status, version.Status)
			require.Equal(t, row.ExpiresAt, version.ExpiresAt)
			require.Equal(t, row.ReceivedAt, version.ReceivedAt)
			require.Empty(t, version.BoundTo)

			cause, withdrawn := version.WithdrawalCause.Get()
			require.Equal(t, tc.cause != "", withdrawn)
			require.Equal(t, tc.cause, cause)

			if tc.entry {
				require.NotNil(t, version.Entry)
				require.Equal(t, row.Manifest, version.Entry.Manifest)
				require.Empty(t, version.Entry.Acceptances, "a first version carries no lineage acceptances")
			} else {
				require.Nil(t, version.Entry)
			}
		})
	}
}

func TestVersionZeroOfNoVaultIsNotOnTheChain(t *testing.T) {
	t.Parallel()

	version, onChain := vault.VersionZero(nil)

	require.False(t, onChain)
	require.Equal(t, vault.Version{}, version)
}

// A row in a state the package does not declare grants nothing: its first
// version is off the chain and can no longer become final.
func TestVersionZeroOfAnUndeclaredStateIsWithdrawn(t *testing.T) {
	t.Parallel()

	version, onChain := vault.VersionZero(firstVersionRow("bogus"))

	require.False(t, onChain)
	require.Equal(t, vault.VersionStatusWithdrawn, version.Status)
	require.False(t, version.WithdrawalCause.Valid)
	require.Nil(t, version.Entry)
}

func TestTheSequenceBoundIsTheLongestLineageLessItsRoot(t *testing.T) {
	t.Parallel()

	require.Equal(t, 63, vault.MaxSequence)
	require.Equal(t, artifacts.MaxLineageLength-1, vault.MaxSequence)
}

func firstVersionRow(state vault.State) *vault.Vault {
	manifest := validManifest()
	receivedAt := time.Date(2026, time.December, 1, 8, 0, 0, 0, time.UTC)

	return &vault.Vault{
		VaultID:    ids.VaultID(uuid.Must(uuid.NewV7())),
		State:      state,
		VaultHash:  hashOf("first"),
		Manifest:   manifest,
		ReceivedAt: receivedAt,
		ExpiresAt:  receivedAt.Add(time.Hour),
		UpdatedAt:  receivedAt.Add(time.Minute),
		Membership: vault.MembershipMember,
	}
}

// Only a version on the node's chain authorises a ceremony for an account
// that names it: the first version of an accepted or joined vault, or a
// later version the node stored as final. Every other first-version state
// and every other stored status authorises nothing. The node holds as a
// vault every first version but a joining vault's, and a later version only
// once it is final.
func TestOnlyAVersionOnTheChainAuthorisesACeremony(t *testing.T) {
	t.Parallel()

	for _, state := range vault.StateValues() {
		t.Run("first version of a "+string(state)+" vault", func(t *testing.T) {
			t.Parallel()

			version, onChain := vault.VersionZero(firstVersionRow(state))

			want := state == vault.StateAccepted || state == vault.StateJoined
			require.Equal(t, want, onChain)
			require.Equal(t, want, version.OnChain())
			require.Equal(t, state != vault.StateJoining, version.HeldAsVault(),
				"only the first version of a joining vault is not held as a vault")
		})
	}

	for _, status := range vault.VersionStatusValues() {
		t.Run("later version "+string(status), func(t *testing.T) {
			t.Parallel()

			version := vault.Version{Sequence: 1, Status: status}

			require.Equal(t, status == vault.VersionStatusFinal, version.OnChain())
			require.Equal(t, status == vault.VersionStatusFinal, version.HeldAsVault(),
				"a later version is held as a vault only once it is on the chain")
		})
	}

	undeclared, _ := vault.VersionZero(firstVersionRow("bogus"))
	require.False(t, undeclared.OnChain(), "a state the package does not declare authorises nothing")
	require.True(t, undeclared.HeldAsVault(), "a first version in an undeclared state is still the node's vault")
}

// firstWithSeats is a first version that names the seats of A, B and C, as
// the cast builds it, and the entry that carries an acceptance by each of
// them.
func (c *cast) firstWithSeats(t *testing.T) (artifacts.VaultManifest, artifacts.LineageEntry) {
	t.Helper()

	ver0 := c.first(t, twoOfThree(), holderA, holderB, holderC)
	created := artifacts.VaultManifest{
		Version: artifacts.VaultManifestVersion2, VaultID: ver0.VaultID, Sequence: 0, PreviousVaultHash: "",
		Change: artifacts.ChangeCreated,
		Participants: []artifacts.Participant{
			seated(c.member(holderA), artifacts.NewSeat(signer(holderA))),
			seated(c.member(holderB), artifacts.NewSeat(signer(holderB))),
			seated(c.member(holderC), artifacts.NewSeat(signer(holderC))),
		},
		AccessRule:      twoOfThree(),
		CreatedAtUnixMs: ver0.CreatedAtUnixMs, ExpiresAtUnixMs: ver0.ExpiresAtUnixMs,
	}
	require.NoError(t, created.Validate(), "the fixture must stay well-formed for the core")

	return created, c.entry(t, created)
}

// rowOf is the vault row that holds root as its first version, with the
// root's acceptances when entry is not nil.
func rowOf(state vault.State, root artifacts.VaultManifest, entry *artifacts.LineageEntry) *vault.Vault {
	row := firstVersionRow(state)
	row.VaultID = ids.VaultID(root.VaultID)
	row.VaultHash = root.Hash()
	row.Manifest = root
	row.RootEntry = entry

	return row
}

// A first version that names seats is read back from its row with the
// acceptances stored for it; one whose acceptances were not stored yet, and
// a first version of the first layout, which carries none, read back without.
func TestVersionZeroCarriesTheStoredRootAcceptances(t *testing.T) {
	t.Parallel()

	created, entry := newCast(t).firstWithSeats(t)
	require.Len(t, entry.Acceptances, 3)

	for _, state := range []vault.State{vault.StateAccepted, vault.StateJoining, vault.StateJoined} {
		t.Run(string(state)+" with the root entry", func(t *testing.T) {
			t.Parallel()

			version, _ := vault.VersionZero(rowOf(state, created, &entry))

			require.NotNil(t, version.Entry)
			require.Equal(t, created, version.Entry.Manifest)
			require.Equal(t, entry.Canonical(), version.Entry.Canonical())
		})

		t.Run(string(state)+" before the root entry is stored", func(t *testing.T) {
			t.Parallel()

			version, _ := vault.VersionZero(rowOf(state, created, nil))

			require.NotNil(t, version.Entry)
			require.Equal(t, created, version.Entry.Manifest)
			require.Empty(t, version.Entry.Acceptances)
		})
	}

	t.Run("a first version of the first layout", func(t *testing.T) {
		t.Parallel()

		row := firstVersionRow(vault.StateAccepted)
		require.Nil(t, row.RootEntry)

		version, onChain := vault.VersionZero(row)

		require.True(t, onChain)
		require.Equal(t, vault.VersionStatusFinal, version.Status)
		require.Equal(t, &artifacts.LineageEntry{Manifest: row.Manifest, Acceptances: nil}, version.Entry)
	})

	t.Run("the status follows the state, not the root entry", func(t *testing.T) {
		t.Parallel()

		version, onChain := vault.VersionZero(rowOf(vault.StateAccepted, created, nil))

		require.True(t, onChain)
		require.Equal(t, vault.VersionStatusFinal, version.Status)
	})
}

// A row awaits its root entry while its first version names seats and none
// of that version's acceptances are stored: a lineage rebuilt from it would
// not verify. A row that holds them, one of the first layout, which carries
// none, and no row at all await nothing.
func TestARowAwaitsTheRootEntryOnlyWhileItsSeatsLackAcceptances(t *testing.T) {
	t.Parallel()

	created, entry := newCast(t).firstWithSeats(t)

	require.True(t, rowOf(vault.StateAccepted, created, nil).AwaitsRootEntry())
	require.False(t, rowOf(vault.StateAccepted, created, &entry).AwaitsRootEntry())
	require.False(t, firstVersionRow(vault.StateAccepted).AwaitsRootEntry())

	var none *vault.Vault
	require.False(t, none.AwaitsRootEntry())
}
