package mpcattempt_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
)

// A Bitcoin account's address format is part of its immutable manifest, and
// input ownership is the family's Prepare: an input paying the same public
// key through another SegWit form -- P2SH-wrapped rather than native -- is
// foreign to this account even though the key could spend it
// cryptographically. The refusal is the seam's own sentinel from
// bitcoin.Prepare, wrapped in the product's invalid-intent classification,
// and it lands before the attempt goes live, so no message exists and the
// attempt registry was never asked for one.
func TestSigningRefusesAForeignInputThroughPrepare(t *testing.T) {
	t.Parallel()

	order := newRecorder()
	live, execution := signingExecutionOn(t, newBitcoinMPCVault(t), order)

	// The recorder also holds the key generation's own steps, so what the
	// refusal must prove is that the signing run ADDED nothing: no attempt
	// went live and no message was computed over the foreign input.
	before := order.taken()

	intent := live.bitcoinIntent(
		t, live.parties[0].bindings.material, protocol.AddressFormatP2SHTestnet, 1)

	_, _, err := execution.RunSigning(t.Context(), mpc.SigningRequest{
		Attempt: live.attempt(account.AttemptKindSigning),
		Intent:  intent,
		Quorum:  live.quorum(0, 1),
	})
	require.ErrorIs(t, err, chain.ErrInputForeign)
	require.ErrorIs(t, err, transactiondomain.ErrIntentInvalid)

	require.Equal(t, before, order.taken(),
		"a foreign input went live or computed before Prepare refused it")
}

// The companion that keeps the refusal from being "refuse this form": the
// SAME key at the account's OWN format reaches the backend. Ownership is a
// property of the pair (account format, input script), not of the key alone.
func TestPrepareAdmitsAnInputInTheAccountsOwnFormat(t *testing.T) {
	t.Parallel()

	order := newRecorder()
	live, execution := signingExecutionOn(t, newBitcoinMPCVault(t), order)

	intent := live.bitcoinIntent(
		t, live.parties[0].bindings.material, protocol.AddressFormatP2WPKHTestnet, 1)

	_, _, err := execution.RunSigning(t.Context(), mpc.SigningRequest{
		Attempt: live.attempt(account.AttemptKindSigning),
		Intent:  intent,
		Quorum:  live.quorum(0, 1),
	})
	require.NoError(t, err)

	require.Contains(t, order.taken(), "sign",
		"an input the account's own format owns never reached the backend")
}
