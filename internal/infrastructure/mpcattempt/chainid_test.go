package mpcattempt_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/infrastructure/mpcattempt"
)

// A hostile Hub labels a mainnet payload as Sepolia. The message a quorum
// signs comes from the PAYLOAD's own numeric chain id, while every projection
// the manager reads comes from the wrapper's CAIP-2 string -- so the manager
// approves "Sepolia" and the quorum signs a mainnet transaction. One EVM
// address lives on every chain, which is what turns the disagreement into a
// spend of a balance nobody authorised.
//
// The refusal must land before a single message is signed: a signature that
// exists is a signature the Hub can broadcast.
func TestSigningRefusesEVMChainIDMismatch(t *testing.T) {
	t.Parallel()

	order := newRecorder()
	live, execution := signingExecution(t, order)

	_, _, err := execution.RunSigning(t.Context(), mpc.SigningRequest{
		Attempt: live.attempt(account.AttemptKindSigning),
		Intent:  live.intent(t, "eip155:11155111", 1),
		Quorum:  live.quorum(0, 1),
	})
	require.Error(t, err)
	require.ErrorIs(t, err, transaction.ErrIntentInvalid)

	require.NotContains(t, order.taken(), "sign",
		"messages were signed for a chain the intent's own label does not name")
}

// The companion that keeps the refusal from being "refuse everything": the
// agreeing pair still reaches the backend.
func TestPlanForAdmitsAnIntentWhoseCAIP2MatchesItsPayload(t *testing.T) {
	t.Parallel()

	order := newRecorder()
	live, execution := signingExecution(t, order)

	_, _, err := execution.RunSigning(t.Context(), mpc.SigningRequest{
		Attempt: live.attempt(account.AttemptKindSigning),
		Intent:  live.intent(t, "eip155:11155111", 11155111),
		Quorum:  live.quorum(0, 1),
	})
	require.NoError(t, err)

	require.Contains(t, order.taken(), "sign",
		"an intent whose two chain ids agree never reached the backend")
}

// An account is bound to an ADDRESS FORMAT, and the format decides which
// networks it may be used on. A chain id outside that set is refused before a
// message exists -- a mainnet account handed a testnet chain id, or the other
// way round, is exactly the mistake that costs money. The refusal CLASS is
// pinned, not just its existence: this door is an invalid intent (the
// intent names a chain the account it names can never be used on), which is
// what the attempt-terminal INTENT_INVALID vocabulary answers, and
// deliberately not the unsupported-protocol door below.
func TestPlanForRefusesAChainOutsideTheAccountsNetworkSet(t *testing.T) {
	t.Parallel()

	order := newRecorder()
	live, execution := signingExecution(t, order)

	// A CAIP-2 label whose namespace is not the one an EVM account answers to.
	// Its own two chain ids are the only thing this test does NOT bend, so
	// nothing but the network set can refuse it.
	intent := live.intent(t, "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1", 11155111)

	_, _, err := execution.RunSigning(t.Context(), mpc.SigningRequest{
		Attempt: live.attempt(account.AttemptKindSigning),
		Intent:  intent,
		Quorum:  live.quorum(0, 1),
	})
	require.ErrorIs(t, err, transaction.ErrIntentInvalid)
	require.NotErrorIs(t, err, transaction.ErrUnsupportedProtocol)
	require.NotContains(t, order.taken(), "sign",
		"a message was signed for a chain this account may not be used on")
}

// The other door of the same resolver, named so the pair cannot quietly
// swap: a chain id an account format can never carry is an invalid intent,
// while an account whose format no family in this process's set serves is an
// unsupported PROTOCOL -- a fact about this build, not about the intent. The
// two wrap different sentinels, and which one travels decides how the
// attempt's failure reads on the wire and in the row.
func TestPlanForSplitsAFamilyThisProcessDoesNotServeFromANetworkOutsideTheSet(t *testing.T) {
	t.Parallel()

	order := newRecorder()
	live, execution := signingExecution(t, order)

	// Tron is a declared format of the protocol vocabulary, and this set --
	// EVM and Bitcoin, the composition the process is built with -- carries
	// no family for it. The committed row and the intent are bent together,
	// so the manifest binding is not what refuses.
	bent := live.parties[0].bindings.account.Manifest
	bent.AddressFormat = protocol.AddressFormatTron
	require.NoError(t, bent.Validate())

	live.parties[0].bindings.account.Manifest = bent
	live.parties[0].bindings.account.AccountManifestHash = account.ManifestHash(bent)

	// As in the refusal above: the recorder also holds the key generation's
	// steps, so the assertion is that the signing run added nothing.
	before := order.taken()

	intent := live.intent(t, "eip155:11155111", 11155111)
	intent.AccountManifestHash = bent.Hash()

	_, _, err := execution.RunSigning(t.Context(), mpc.SigningRequest{
		Attempt: live.attempt(account.AttemptKindSigning),
		Intent:  intent,
		Quorum:  live.quorum(0, 1),
	})
	require.ErrorIs(t, err, transaction.ErrUnsupportedProtocol)
	require.NotErrorIs(t, err, transaction.ErrIntentInvalid)
	require.Equal(t, before, order.taken(),
		"an account format no family serves went live or computed before the resolver refused it")
}

// signingExecution is the default-vault form of signingExecutionOn: one party
// wired to the recording backend, holding activated key material of its own.
// The backend is a double because what is under test is what happens BEFORE
// it is called.
func signingExecution(t *testing.T, order *recorder) (*mpcVault, *mpcattempt.Execution) {
	t.Helper()

	return signingExecutionOn(t, newMPCVault(t), order)
}

// signingExecutionOn runs one party's key generation over the recording
// backend and leaves the party holding the active material it produced, so a
// signing test can hand the execution an intent about THIS account.
func signingExecutionOn(
	t *testing.T, live *mpcVault, order *recorder,
) (*mpcVault, *mpcattempt.Execution) {
	t.Helper()

	execution := doubledExecution(t, live, order)

	manifest := live.account

	generated, _, err := execution.RunDKG(t.Context(), mpc.DKGRequest{
		Attempt: live.attempt(account.AttemptKindDKG), Manifest: &manifest,
	})
	require.NoError(t, err)

	live.parties[0].bindings.material = generated.Material
	live.parties[0].bindings.material.State = account.MaterialStateActive

	return live, execution
}

// A share is pending between key generation and the certificate that activates
// it. Signing one is signing under a key whose convergence no certificate has
// ever verified and whose account was never published -- the architecture binds
// a decision to the active account manifest and epoch, and a hostile Hub that
// announces a transaction for an account still in DKG is asking for exactly
// that.
//
// The refusal has to land before the messages reach the backend: what makes
// this a defect rather than an ordering preference is that the signature would
// exist.
func TestShareRefusesPendingMaterialForSigning(t *testing.T) {
	t.Parallel()

	order := newRecorder()
	live, execution := signingExecution(t, order)

	live.parties[0].bindings.material.State = account.MaterialStatePending

	_, _, err := execution.RunSigning(t.Context(), mpc.SigningRequest{
		Attempt: live.attempt(account.AttemptKindSigning),
		Intent:  live.intent(t, "eip155:11155111", 11155111),
		Quorum:  live.quorum(0, 1),
	})
	require.Error(t, err)
	require.ErrorIs(t, err, mpc.ErrMaterialUnusable)

	require.NotContains(t, order.taken(), "sign",
		"a transaction was signed with key material no certificate had activated")
}

// The other half of the same rule, and the reason it is expressed per attempt
// kind rather than as one state requirement: the activation self-test is what
// PROVES a pending share can sign, so it must keep admitting one.
func TestTheActivationSelfTestStillAdmitsPendingMaterial(t *testing.T) {
	t.Parallel()

	order := newRecorder()
	live, execution := signingExecution(t, order)

	self := live.parties[0]
	self.bindings.material.State = account.MaterialStatePending

	adopted := live.attempt(account.AttemptKindActivation)

	// The backend double returns no signature, so the self-test finishes with
	// no quorum signature -- which is exactly what makes this assertion about
	// the material gate alone: the run reached the backend at all.
	_, _, err := execution.RunActivationSelfTest(t.Context(), mpc.ActivationRequest{
		Attempt:   adopted,
		Challenge: live.challenge(adopted, self.bindings.material.PublicKey),
		Quorum:    live.quorum(0, 1),
	})
	require.NoError(t, err)

	require.Contains(t, order.taken(), "sign",
		"the activation self-test refused the pending share it exists to prove")
}
