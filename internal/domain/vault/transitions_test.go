package vault_test

import (
	"testing"
	"time"

	"github.com/gokern/transition"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/vault"
)

// Only a manager decision with its signed artifact moves a vault out of
// invited. Exercise every state/command pair.

func decisionInstant() time.Time {
	return time.Date(2026, time.September, 10, 9, 0, 0, 0, time.UTC)
}

func vaultIn(state vault.State) *vault.Vault {
	return &vault.Vault{State: state}
}

func TestVaultCommandsWalkTheWholeTable(t *testing.T) {
	t.Parallel()

	moves := []struct {
		name   string
		target vault.State
		apply  func(*vault.Vault) error
	}{
		{"Accept", vault.StateAccepted, func(v *vault.Vault) error {
			return v.Accept(&vault.StoredAcceptance{ArtifactHash: "hash"}, decisionInstant())
		}},
		{"Reject", vault.StateRejected, func(v *vault.Vault) error {
			return v.Reject(&vault.StoredAcceptance{ArtifactHash: "hash"}, decisionInstant())
		}},
	}

	for _, from := range vault.StateValues() {
		for _, move := range moves {
			t.Run(string(from)+"->"+move.name, func(t *testing.T) {
				t.Parallel()

				live := from == vault.StateInvited
				value := vaultIn(from)

				err := move.apply(value)

				if live {
					require.NoError(t, err)
					require.Equal(t, move.target, value.State)
				} else {
					require.ErrorIs(t, err, transition.ErrForbidden)
					require.Equal(t, from, value.State, "a refused move left the row as it was")
				}
			})
		}
	}
}

func TestAcceptCarriesTheStoredArtifact(t *testing.T) {
	t.Parallel()

	value := vaultIn(vault.StateInvited)
	acceptance := &vault.StoredAcceptance{ArtifactHash: "the-hash", DecidedAt: decisionInstant()}

	require.NoError(t, value.Accept(acceptance, decisionInstant()))

	require.Equal(t, vault.StateAccepted, value.State)
	require.Equal(t, acceptance, value.Acceptance)
	require.True(t, value.DecidedAt.Valid)
	require.Equal(t, decisionInstant(), value.DecidedAt.Val)
	require.Equal(t, decisionInstant(), value.UpdatedAt)
}

func TestStatePredicates(t *testing.T) {
	t.Parallel()

	for _, state := range vault.StateValues() {
		value := vaultIn(state)

		require.Equal(t, state == vault.StateAccepted, value.State.Accepted())
		require.Equal(t, state == vault.StateInvited, value.State.AwaitingDecision())
		require.Equal(t, state == vault.StateExpired, value.State.Expired())
	}
}

// expired has no writer: nothing in this signer rewrites a vault whose window
// closed. The decide path refuses it, the acceptance stays whatever was
// committed, and the state exists because the vocabulary's CHECK admits it.
func TestExpiredHasNoWriterAndNoWayBack(t *testing.T) {
	t.Parallel()

	expired := vaultIn(vault.StateExpired)

	require.True(t, expired.State.Expired())
	require.ErrorIs(t, expired.Accept(&vault.StoredAcceptance{}, decisionInstant()),
		transition.ErrForbidden)
	require.ErrorIs(t, expired.Reject(&vault.StoredAcceptance{}, decisionInstant()),
		transition.ErrForbidden)
	require.Equal(t, vault.StateExpired, expired.State)
}

// A state no table declares allows nothing, so a row holding a value the code
// does not know fails closed instead of walking out of it.
func TestAnUndeclaredStateAllowsNoCommand(t *testing.T) {
	t.Parallel()

	require.ErrorIs(t, vaultIn("bogus").Accept(&vault.StoredAcceptance{}, decisionInstant()), transition.ErrForbidden)
	require.ErrorIs(t, vaultIn("bogus").Reject(&vault.StoredAcceptance{}, decisionInstant()), transition.ErrForbidden)
}
