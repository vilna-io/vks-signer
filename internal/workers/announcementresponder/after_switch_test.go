package announcementresponder_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// An intent of the account's previous state, naming its manifest hash and
// key epoch 0, announced after the account moved to key epoch 1, is refused
// as stale with the words of any intent of a state the node does not stand
// on, and is not stored: the transactions port is asked nothing.
func TestAnIntentOfThePreviousStateIsRefusedAfterTheSwitch(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)

	switched := sample.activeAccountRow("sha256:" + zeroHex())
	switched.Manifest.KeyEpoch = 1
	switched.KeyEpoch = 1
	switched.AccountManifestHash = account.ManifestHash(switched.Manifest)
	self.accounts.value = switched

	previous := sample.intent()
	require.Equal(t, account.PrefixedHash(account.ManifestHash(sample.accountM)), previous.AccountManifestHash)
	require.Zero(t, previous.KeyEpoch)

	frame := self.announce(t, sample.decisionControlFor(previous))

	refusal := requireRefusal(t, frame, pairing.ErrorStaleAttempt)
	require.Equal(t, "this intent names a manifest or key epoch this signer did not activate", refusal.Message)
	require.Empty(t, self.evidence.recorded, "a stale intent was recorded as evidence")
}
