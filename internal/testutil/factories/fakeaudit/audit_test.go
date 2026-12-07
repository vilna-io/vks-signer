package fakeaudit_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/canonical"

	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/testutil/factories/fakeaudit"
)

// requireCanonicalProjection pins the projection the chain and the storage
// schema both carry beside the bytes: the hash is the real artifact's own
// domain-separated digest of exactly the bytes beside it, in the 71-character
// "sha256:" shape the schema's CHECK demands, and the signature column is
// non-empty (an empty one is a constraint violation, not a missing
// signature).
func requireCanonicalProjection(t *testing.T, event *audit.Event) {
	t.Helper()

	require.Len(t, event.CanonicalHash, 71, "the canonical hash is not the shape the schema's CHECK pins")
	require.True(t, strings.HasPrefix(event.CanonicalHash, "sha256:"), "the canonical hash carries no domain label")
	require.Equal(t, canonical.HashString(canonical.DomainAuditEvent, event.CanonicalBytes), event.CanonicalHash,
		"the canonical hash is not the hash of the bytes beside it")
	require.NotEmpty(t, event.IdentitySignature, "the schema refuses an empty signature column")
}

func TestEvent(t *testing.T) {
	t.Parallel()

	t.Run("opens the chain at the origin the schema's CHECK pins", func(t *testing.T) {
		t.Parallel()

		event := fakeaudit.Event()

		// The origin pairing: sequence zero and no previous hash, or neither
		// half of it. A first link carrying sequence one over a nil
		// predecessor -- the shape this factory once minted -- is a row the
		// origin CHECK refuses.
		require.Equal(t, int64(0), event.Sequence, "the chain opens at sequence zero")
		require.False(t, event.PreviousEventHash.Valid, "the opening link has no predecessor")

		require.False(t, event.VaultID.Valid, "a signer-shaped event names no vault")
		require.False(t, event.AccountID.Valid, "a signer-shaped event names no account")

		known := false
		for _, eventType := range audit.EventTypes() {
			if eventType == audit.EventType(event.EventType) {
				known = true
			}
		}
		require.True(t, known, "the factory invented an event type the vocabulary does not declare")

		requireCanonicalProjection(t, event)
	})

	t.Run("produces unique events", func(t *testing.T) {
		t.Parallel()

		first, second := fakeaudit.Event(), fakeaudit.Event()

		require.NotEqual(t, first.EventID, second.EventID)
	})
}

func TestEventAfter(t *testing.T) {
	t.Parallel()

	t.Run("chains the next link to its predecessor", func(t *testing.T) {
		t.Parallel()

		first := fakeaudit.Event()
		second := fakeaudit.EventAfter(first)

		// One chain is one signer: the chain CHECK and the artifact's own
		// VerifyChain both refuse a link that switches identity mid-chain.
		require.Equal(t, first.SignerID, second.SignerID, "a chain that changed signer is not a chain")
		require.Equal(t, first.Sequence+1, second.Sequence)
		require.True(t, second.PreviousEventHash.Valid, "a follower owes the origin CHECK a predecessor")
		require.Equal(t, first.CanonicalHash, second.PreviousEventHash.Val)

		requireCanonicalProjection(t, second)
	})
}
