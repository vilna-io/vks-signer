package mpcattempt_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/wire/v2"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/bitcoin"
	"github.com/vilna-io/vks-core/chain/evm"
	"github.com/vilna-io/vks-core/keyprofile"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Three signer nodes and real cb-mpc. This is the file that proves the pieces
// this adapter builds fit together: the two manifests read from committed
// storage, the roster resolved through an untrusted directory and verified
// against the vault's own fingerprints, the share sealed under the account
// axis, and a key that can actually sign.

// runDKG runs the key generation on all three parties at once and returns what
// each produced, in party order.
func runDKG(t *testing.T, live *mpcVault) []mpc.DKGResult {
	t.Helper()

	manifest := live.account
	attempt := live.attempt(account.AttemptKindDKG)

	live.wire(0, 1, 2)

	results := make([]mpc.DKGResult, len(live.parties))
	failures := make([]error, len(live.parties))

	run(t, len(live.parties), func(index int) {
		results[index], _, failures[index] = live.execution(live.parties[index]).RunDKG(
			t.Context(), mpc.DKGRequest{Attempt: attempt, Manifest: &manifest})
	})

	for index, err := range failures {
		require.NoErrorf(t, err, "party %d failed its key generation", index)
	}

	for index, party := range live.parties {
		party.bindings.material = results[index].Material
	}

	return results
}

// activateMaterial marks every party's share active, which on the real path is
// the account certificate's own doing. Signing requires it: a transaction
// under a share no certificate verified is a signature nobody can account for.
func activateMaterial(live *mpcVault) {
	for _, party := range live.parties {
		party.bindings.material.State = account.MaterialStateActive
	}
}

// The whole ceremony, on the real backend: three parties generate a key,
// agree about what they produced, and each seals its own share under its own
// master key.
func TestThreeSignersGenerateOneAccountKey(t *testing.T) {
	t.Parallel()

	live := newMPCVault(t)
	results := runDKG(t, live)

	attestations := make([]*artifacts.KeyAttestation, len(results))

	for index, result := range results {
		party := live.parties[index]

		decoded, err := artifacts.DecodeKeyAttestation(result.Attestation.Canonical)
		require.NoError(t, err)

		// The decoder returns no signature: it stands OVER these bytes and
		// cannot be inside them. It travels beside them, in the stored pair.
		decoded.IdentitySignature = result.Attestation.IdentitySignature

		profile, known := keyprofile.For(live.account.Protocol.Suite)
		require.True(t, known)

		require.NoErrorf(t, decoded.Verify(party.public, profile),
			"party %d's attestation does not verify under its own identity key", index)

		seat, seated := live.vault.SeatOf(party.signerID.UUID())
		require.True(t, seated)
		require.Equalf(t, seat, decoded.Seat, "party %d attested another seat than its own", index)
		require.Equal(t, artifacts.KeyOriginDKG, decoded.Origin)
		require.Empty(t, decoded.BaseCertificateHash)

		// The own public share is the one the share this party sealed holds.
		require.Equalf(t, ownPublicShareOf(t, party, result.Material), decoded.OwnPublicShare,
			"party %d attested another own public share than its stored share holds", index)

		attestations[index] = decoded
	}

	field, agreed := artifacts.AgreeOnKeyAttestations(attestations)
	require.Truef(t, agreed, "the three parties disagree about %s", field)

	// Every party derived the SAME account key, and each derived it from its
	// own material rather than from anything a peer or the Hub asserted.
	for index, result := range results {
		require.Equalf(t, results[0].Material.PublicKey, result.Material.PublicKey,
			"party %d holds another account key", index)
		require.Equal(t, account.MaterialStatePending, result.Material.State,
			"a share was stored active before its certificate activated it")
		require.NotEmpty(t, result.Material.SealedBytes)
		require.NotEqual(t, result.Material.SealedBytes, result.Material.PublicKey)
	}

	// The address every attestation names is the one this account's own key
	// derives, through the set rather than from anything announced.
	chainAccount, err := chain.NewAccount(protocol.AddressFormatEVM, results[0].Material.PublicKey)
	require.NoError(t, err)

	family, resolveErr := executionChains.ForFormat(chainAccount.Format)
	require.NoError(t, resolveErr)

	address, deriveErr := family.DeriveAddress(chainAccount)
	require.NoError(t, deriveErr)

	require.Equal(t, address, attestations[0].Address)
}

// Each execution method must quiesce its transport while returning an unfired
// release to the caller. Exercise DKG, self-test and signing on the same party,
// comparing counter deltas because its registry is shared across those calls.
func TestRunDKGHandsBackAnUnfiredReleaseOnSuccess(t *testing.T) {
	t.Parallel()

	live := newMPCVault(t)
	manifest := live.account
	dkgAttempt := live.attempt(account.AttemptKindDKG)

	live.wire(0, 1, 2)

	dkgResults := make([]mpc.DKGResult, len(live.parties))
	dkgReleases := make([]func(), len(live.parties))
	dkgFailures := make([]error, len(live.parties))

	run(t, len(live.parties), func(index int) {
		dkgResults[index], dkgReleases[index], dkgFailures[index] = live.execution(live.parties[index]).RunDKG(
			t.Context(), mpc.DKGRequest{Attempt: dkgAttempt, Manifest: &manifest})
	})

	for index, err := range dkgFailures {
		require.NoErrorf(t, err, "party %d failed its key generation", index)
	}

	for index, party := range live.parties {
		party.bindings.material = dkgResults[index].Material
	}

	self := live.parties[0]

	require.NotNil(t, dkgReleases[0],
		"RunDKG's own doc: release must be non-nil on every return once Open has succeeded")
	require.Equal(t, int64(1), self.attempts.quiesced.Load(),
		"Quiesce did not reach the registry double: RunDKG's own defer regressed")
	require.Zero(t, self.attempts.released.Load(),
		"the registry released the attempt before RunDKG returned it")

	dkgReleases[0]()

	require.Equal(t, int64(1), self.attempts.released.Load(),
		"calling the returned release did not reach the registry double at all")

	// RunActivationSelfTest, same party, same double: the counters carry
	// forward from DKG, so every assertion below is a DELTA against the
	// snapshot taken just before this call, not an absolute count.
	activateMaterial(live)

	activationAttempt := live.attempt(account.AttemptKindActivation)
	activationQuorum := live.quorum(0, 1)
	challenge := live.challenge(activationAttempt, dkgResults[0].Material.PublicKey)

	live.wire(0, 1)

	quiescedBeforeActivation := self.attempts.quiesced.Load()
	releasedBeforeActivation := self.attempts.released.Load()

	activationReleases := make([]func(), len(activationQuorum))
	activationFailures := make([]error, len(activationQuorum))

	run(t, len(activationQuorum), func(index int) {
		_, activationReleases[index], activationFailures[index] = live.execution(live.parties[index]).
			RunActivationSelfTest(t.Context(), mpc.ActivationRequest{
				Attempt: activationAttempt, Challenge: challenge, Quorum: activationQuorum,
			})
	})

	for index, err := range activationFailures {
		require.NoErrorf(t, err, "quorum member %d failed the self-test", index)
	}

	require.NotNil(t, activationReleases[0],
		"RunActivationSelfTest's own doc: release must be non-nil once Open has succeeded")
	require.Equal(t, quiescedBeforeActivation+1, self.attempts.quiesced.Load(),
		"Quiesce did not reach the registry double for RunActivationSelfTest: its own defer regressed")
	require.Equal(t, releasedBeforeActivation, self.attempts.released.Load(),
		"the registry released the attempt before RunActivationSelfTest returned it")

	activationReleases[0]()

	require.Equal(t, releasedBeforeActivation+1, self.attempts.released.Load(),
		"calling RunActivationSelfTest's returned release did not reach the registry double")

	// RunSigning, same party, same double, one more delta on top of the two
	// above. Material is already active from the block above -- signing
	// needs it, but activateMaterial is not the trigger for anything
	// per-attempt, so calling it again would only repeat the same write.
	intent := live.intent(t, "eip155:11155111", 11155111)
	signingAttempt := live.attempt(account.AttemptKindSigning)
	signingMembers := []int{0, 1}
	signingQuorum := live.quorum(signingMembers...)

	live.wire(signingMembers...)

	quiescedBeforeSigning := self.attempts.quiesced.Load()
	releasedBeforeSigning := self.attempts.released.Load()

	signingReleases := make([]func(), len(signingQuorum))
	signingFailures := make([]error, len(signingQuorum))

	run(t, len(signingQuorum), func(index int) {
		_, signingReleases[index], signingFailures[index] = live.execution(live.parties[signingMembers[index]]).
			RunSigning(t.Context(), mpc.SigningRequest{
				Attempt: signingAttempt, Intent: intent, Quorum: signingQuorum,
			})
	})

	for index, err := range signingFailures {
		require.NoErrorf(t, err, "quorum member %d failed the signature", index)
	}

	require.NotNil(t, signingReleases[0],
		"RunSigning's own doc: release must be non-nil once Open has succeeded")
	require.Equal(t, quiescedBeforeSigning+1, self.attempts.quiesced.Load(),
		"Quiesce did not reach the registry double for RunSigning: its own defer regressed")
	require.Equal(t, releasedBeforeSigning, self.attempts.released.Load(),
		"the registry released the attempt before RunSigning returned it")

	signingReleases[0]()

	require.Equal(t, releasedBeforeSigning+1, self.attempts.released.Load(),
		"calling RunSigning's returned release did not reach the registry double")
}

// Every artifact and every envelope of an attempt is bound to the ACCOUNT
// axis, and this is where that is asserted rather than read off the source.
//
// Three separate bindings, one question each. The attestation carries the
// account, its manifest hash and the epoch, so a hub cannot present the result
// of one account's ceremony as another's. The registry is opened under the
// same values, so an envelope that names a different account is not this
// attempt's. And the SHARE is sealed under those values too, which is the one
// of the three that fails closed rather than loudly: a share sealed on one
// account's axis does not open on another's at all.
func TestTheAttemptIsBoundToTheAccountAxis(t *testing.T) {
	t.Parallel()

	live := newMPCVault(t)
	results := runDKG(t, live)

	self := live.parties[0]

	attestation, err := artifacts.DecodeKeyAttestation(results[0].Attestation.Canonical)
	require.NoError(t, err)

	require.Equal(t, live.accountID.UUID(), attestation.AccountID)
	require.Equal(t, live.accountManifestHash(), attestation.AccountManifestHash)
	require.Equal(t, uint64(0), attestation.KeyEpoch)

	// The registry saw the same axis, and it saw the suite the ACCOUNT
	// declares rather than whatever the build happens to link.
	bindings := self.attempts.taken()
	require.Len(t, bindings, 1)
	require.Equal(t, live.accountID, bindings[0].AccountID)
	require.Equal(t, live.accountManifestHash(), bindings[0].AccountManifestHash)
	require.Equal(t, uint64(0), bindings[0].KeyEpoch)
	require.Equal(t, live.account.Protocol.Suite, bindings[0].Suite)
	require.Equal(t, account.AttemptKindDKG, bindings[0].Kind)

	// The share is sealed on the account axis: rebuilt with another account
	// id, the same ciphertext does not open.
	stored := results[0].Material
	require.Equal(t, live.accountID, stored.AccountID)

	sealed, err := decodeSealed(stored.SealedBytes)
	require.NoError(t, err)

	opened, err := self.custody.Open(t.Context(), materialBindingOf(stored), sealed)
	require.NoError(t, err)

	t.Cleanup(opened.Zero)

	elsewhere := materialBindingOf(stored)
	elsewhere.AccountID = ids.AccountID(uuid.New())

	_, err = self.custody.Open(t.Context(), elsewhere, sealed)
	require.Error(t, err, "a share sealed for one account opened under another account's binding")
}

// The activation self-test, on one minimal quorum: the two parties sign the
// Hub's one-time challenge, the designated result party verifies the signature
// against the account's own key through the suite's key profile, and both
// attest to having taken part.
func TestAMinimalQuorumSelfTestsTheKeyItGenerated(t *testing.T) {
	t.Parallel()

	live := newMPCVault(t)
	results := runDKG(t, live)

	attempt := live.attempt(account.AttemptKindActivation)
	quorum := live.quorum(0, 1)

	challenge := live.challenge(attempt, results[0].Material.PublicKey)

	profile, known := keyprofile.For(live.account.Protocol.Suite)
	require.True(t, known)
	require.NoError(t, challenge.Validate(profile))

	live.wire(0, 1)

	selfTests := make([]mpc.ActivationResult, len(quorum))
	failures := make([]error, len(quorum))

	run(t, len(quorum), func(index int) {
		selfTests[index], _, failures[index] = live.execution(live.parties[index]).RunActivationSelfTest(
			t.Context(), mpc.ActivationRequest{
				Attempt: attempt, Challenge: challenge, Quorum: quorum,
			})
	})

	for index, err := range failures {
		require.NoErrorf(t, err, "quorum member %d failed the self-test", index)
	}

	// Only the designated result party carries the account's signature, and it
	// verifies under the account's own public key.
	require.NotEmpty(t, selfTests[0].QuorumSignature, "the result party produced no quorum signature")
	require.Empty(t, selfTests[1].QuorumSignature, "a party that is not the result party produced one")

	digest := challenge.Digest()
	require.NoError(t, profile.Verify(results[0].Material.PublicKey, digest[:], selfTests[0].QuorumSignature))

	for index := range quorum {
		decoded, err := artifacts.DecodeActivationAttestation(selfTests[index].Attestation.Canonical)
		require.NoError(t, err)

		decoded.IdentitySignature = selfTests[index].Attestation.IdentitySignature

		require.NoError(t, decoded.Verify(live.parties[index].public))
		require.Equal(t, challenge.Hash(), decoded.ChallengeHash)
		require.Equal(t, live.accountManifestHash(), decoded.AccountManifestHash)
	}
}

// A challenge about another account, another epoch or another key is refused
// before a single frame, and each of the three is its own case.
//
// The attestation this signer would sign names the challenge only by hash, so
// a challenge naming somebody else's manifest would bind this node to a
// self-test it never ran for an account it does not hold.
func TestAnActivationChallengeMustNameThisAccountAndThisKey(t *testing.T) {
	t.Parallel()

	live := newMPCVault(t)
	results := runDKG(t, live)

	self := live.parties[0]
	key := results[0].Material.PublicKey

	cases := map[string]func(c *artifacts.ActivationChallenge){
		"another account":       func(c *artifacts.ActivationChallenge) { c.AccountID = uuid.New() },
		"another manifest":      func(c *artifacts.ActivationChallenge) { c.AccountManifestHash = driftedHash },
		"another key epoch":     func(c *artifacts.ActivationChallenge) { c.KeyEpoch = 7 },
		"another account's key": func(c *artifacts.ActivationChallenge) { c.PublicKey = otherKey(t) },
	}

	for name, bend := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			attempt := live.attempt(account.AttemptKindActivation)
			challenge := live.challenge(attempt, key)
			bend(challenge)

			self.attempts.use(refusingTransport{t: t})

			_, _, err := live.execution(self).RunActivationSelfTest(t.Context(), mpc.ActivationRequest{
				Attempt: attempt, Challenge: challenge, Quorum: live.quorum(0, 1),
			})
			require.Error(t, err)
		})
	}
}

// One signature, one broadcastable transaction: the messages are computed from
// the structured intent by the signers themselves, and only the designated
// result party assembles and reports the result.
func TestAMinimalQuorumSignsATransaction(t *testing.T) {
	t.Parallel()

	live := newMPCVault(t)
	results := runDKG(t, live)

	// What the account certificate does on the real path: a share is pending
	// until one activates it, and no transaction is signed under a pending one.
	activateMaterial(live)

	intent := live.intent(t, "eip155:11155111", 11155111)

	attempt := live.attempt(account.AttemptKindSigning)
	members := []int{0, 2}
	quorum := live.quorum(members...)

	live.wire(members...)

	signed := make([]mpc.SigningResult, len(quorum))
	failures := make([]error, len(quorum))

	run(t, len(quorum), func(index int) {
		signed[index], _, failures[index] = live.execution(live.parties[members[index]]).RunSigning(
			t.Context(), mpc.SigningRequest{Attempt: attempt, Intent: intent, Quorum: quorum})
	})

	for index, err := range failures {
		require.NoErrorf(t, err, "quorum member %d failed the signature", index)
	}

	require.True(t, signed[0].Completed, "the designated result party produced no result")
	require.False(t, signed[1].Completed, "a party that is not the result party claimed one")
	require.Empty(t, signed[1].Result)
	require.Equal(t, chain.FormTransaction, signed[0].Form,
		"a self-paid transfer assembled something other than a broadcastable transaction")

	result, err := artifacts.DecodeTransactionResult(signed[0].Result)
	require.NoError(t, err)
	require.NoError(t, result.Validate())
	require.Equal(t, intent.Hash(), result.IntentHash)
	require.Equal(t, attempt.AttemptID.UUID(), result.AttemptID)
	require.Equal(t, live.accountID.UUID(), result.AccountID)
	require.Equal(t, live.accountManifestHash(), result.AccountManifestHash)
	require.Equal(t, signed[0].RawTransaction, result.RawTransaction)
	require.Equal(t, signed[0].TransactionHash, result.TransactionHash)

	// The signed transaction recovers to THIS account's own address, which is
	// the property a mis-wired ceremony would break silently.
	chainAccount, err := chain.NewAccount(protocol.AddressFormatEVM, results[0].Material.PublicKey)
	require.NoError(t, err)

	family, resolveErr := executionChains.ForFormat(chainAccount.Format)
	require.NoError(t, resolveErr)

	address, deriveErr := family.DeriveAddress(chainAccount)
	require.NoError(t, deriveErr)

	require.Equal(t, address, senderOf(t, signed[0].RawTransaction))
}

// A sponsored action's plan carries TWO signing requests, and both of them
// have to survive the trip through cb-mpc and come back into Assemble in the
// order the plan named them: index 0 is the
// authorization tuple's own EIP-7702 sighash, index 1 the HandleOps EIP-712
// digest of the action itself.
//
// Nothing in this signer may special-case the count. What proves it here is
// the ingredient that comes out: it carries an action signature AND an
// authorization tuple, and each of the two recovers independently to THIS
// account's own address. Two signatures assembled in the wrong order recover
// to two addresses that are not this account, so a swap cannot pass; one
// signature dropped leaves the ingredient missing half of itself.
//
// The recoveries are made with go-ethereum, not with anything this repository
// wrote, for the same reason senderOf exists: the question is whether the
// wider world would accept these bytes.
func TestAMinimalQuorumSignsASponsoredActionWithTwoRequests(t *testing.T) {
	t.Parallel()

	live := newMPCVault(t)
	results := runDKG(t, live)
	activateMaterial(live)

	chainAccount, err := chain.NewAccount(protocol.AddressFormatEVM, results[0].Material.PublicKey)
	require.NoError(t, err)

	accountAddress, err := evm.DeriveAddress(chainAccount)
	require.NoError(t, err)

	intent := live.sponsoredIntent(t, sepoliaChainID)

	// Check both Prepare requests and their order before execution. The resulting
	// ingredient is checked separately below.
	plan, err := evm.Family{}.Prepare(chainAccount, intent.ChainIntent())
	require.NoError(t, err)
	require.Len(t, plan.Requests, 2, "a sponsored action with an installation signs two messages")
	require.Equal(t, 0, plan.Requests[0].Index)
	require.Equal(t, "authorization", plan.Requests[0].Label)
	require.Equal(t, 1, plan.Requests[1].Index)
	require.Equal(t, "action", plan.Requests[1].Label)

	attempt := live.attempt(account.AttemptKindSigning)
	members := []int{0, 2}
	quorum := live.quorum(members...)
	live.wire(members...)

	signed := make([]mpc.SigningResult, len(quorum))
	failures := make([]error, len(quorum))

	run(t, len(quorum), func(index int) {
		signed[index], _, failures[index] = live.execution(live.parties[members[index]]).RunSigning(
			t.Context(), mpc.SigningRequest{Attempt: attempt, Intent: intent, Quorum: quorum})
	})

	for index, err := range failures {
		require.NoErrorf(t, err, "quorum member %d failed the sponsored signature", index)
	}

	require.True(t, signed[0].Completed, "the designated result party produced no result")
	require.Equal(t, chain.FormIngredient, signed[0].Form,
		"a sponsored action assembled something other than an ingredient")
	require.Empty(t, signed[1].Form, "a party that assembled nothing reported a form")

	ingredient, err := evm.DecodeIngredient(signed[0].RawTransaction)
	require.NoError(t, err)
	require.NotNil(t, ingredient.Action, "the ingredient carries no action signature")
	require.NotNil(t, ingredient.Authorization, "the ingredient carries no authorization tuple")

	// Request 1's answer: the action signature recovers to this account over
	// the HandleOps digest recomputed here from the ingredient's own bytes.
	digest := evm.HandleOpsDigest(
		sepoliaChainID, accountAddress, ingredient.Action.UserOps,
		ingredient.Action.DelegateNonce, sponsorAddress)
	require.Equal(t, accountAddress, compactSignerOf(t, digest, ingredient.Action.R, ingredient.Action.VS))

	// Request 0's answer: the tuple's authority is the same account, through
	// go-ethereum's own EIP-7702 recovery.
	authority, err := ingredient.Authorization.Authority()
	require.NoError(t, err)
	require.Equal(t, accountAddress, authority)

	// And the tuple is the one the plan asked for, not a second copy of the
	// action's own fields under another name.
	delegate, ok := evm.DelegateFor(sepoliaChainID)
	require.True(t, ok, "Sepolia must carry a delegate for this fixture to be buildable at all")
	require.Equal(t, delegate.Address, ingredient.Authorization.Delegate)
	require.Equal(t, sepoliaChainID, ingredient.Authorization.ChainID)

	require.Equal(t, "0x"+hex.EncodeToString(digest[:]), signed[0].TransactionHash,
		"an ingredient is known by the action digest it answers")
}

// compactSignerOf recovers the address behind the compact (r, vs) signature
// form an ingredient carries: vs holds the recovery parity in its own top bit
// and s in the remaining 255. go-ethereum does the recovery, so nothing this
// repository wrote is on both sides of the assertion.
func compactSignerOf(t *testing.T, digest [32]byte, sigR, sigVS [32]byte) string {
	t.Helper()

	parity := sigVS[0] >> 7

	s := sigVS
	s[0] &^= 1 << 7

	signature := make([]byte, 0, 65)
	signature = append(signature, sigR[:]...)
	signature = append(signature, s[:]...)
	signature = append(signature, parity)

	public, err := crypto.SigToPub(digest[:], signature)
	require.NoError(t, err)

	return crypto.PubkeyToAddress(*public).Hex()
}

// A Bitcoin account's address format is part of its immutable manifest. An
// input paying the same public key through another script form is therefore
// foreign to this account even though the family can spend it cryptographically.
func TestSigningRefusesBitcoinInputOfOtherFormat(t *testing.T) {
	t.Parallel()

	live := newBitcoinMPCVault(t)
	results := runDKG(t, live)
	activateMaterial(live)

	self := live.parties[0]
	self.attempts.use(refusingTransport{t: t})
	intent := live.bitcoinIntent(t, results[0].Material, protocol.AddressFormatP2SHTestnet, 1)
	openedBefore := self.attempts.opened.Load()

	_, _, err := live.execution(self).RunSigning(t.Context(), mpc.SigningRequest{
		Attempt: live.attempt(account.AttemptKindSigning), Intent: intent, Quorum: live.quorum(0, 1),
	})
	require.ErrorIs(t, err, transactiondomain.ErrIntentInvalid)
	require.ErrorIs(t, err, chain.ErrInputForeign)
	require.Equal(t, openedBefore, self.attempts.opened.Load(), "a foreign-format input opened an MPC attempt")
}

// Bitcoin produces one independent BIP-143 request per input. The signer
// passes the whole family plan to cb-mpc and the designated party assembles a
// transaction whose witness validates on both inputs.
func TestSigningSignsTwoBitcoinInputs(t *testing.T) {
	t.Parallel()

	live := newBitcoinMPCVault(t)
	results := runDKG(t, live)
	activateMaterial(live)

	intent := live.bitcoinIntent(t, results[0].Material, protocol.AddressFormatP2WPKHTestnet, 2)
	attempt := live.attempt(account.AttemptKindSigning)
	members := []int{0, 2}
	quorum := live.quorum(members...)
	live.wire(members...)

	signed := make([]mpc.SigningResult, len(quorum))
	failures := make([]error, len(quorum))
	run(t, len(quorum), func(index int) {
		signed[index], _, failures[index] = live.execution(live.parties[members[index]]).RunSigning(
			t.Context(), mpc.SigningRequest{Attempt: attempt, Intent: intent, Quorum: quorum})
	})

	for index, err := range failures {
		require.NoErrorf(t, err, "quorum member %d failed the Bitcoin signature", index)
	}

	require.True(t, signed[0].Completed)
	require.False(t, signed[1].Completed)

	var transaction wire.MsgTx
	require.NoError(t, transaction.Deserialize(bytes.NewReader(signed[0].RawTransaction)))
	require.Len(t, transaction.TxIn, 2)
	for index, input := range transaction.TxIn {
		require.Empty(t, input.SignatureScript, "input %d", index)
		require.Len(t, input.Witness, 2, "input %d", index)
	}
}

// An intent about another account is refused before a message exists.
//
// The result artifact is stamped with the ATTEMPT's account and epoch, so an
// intent about somebody else's account would be signed and then reported under
// this one -- a signature this node cannot account for, carrying an account id
// it never authorised.
func TestASigningIntentMustNameTheAccountTheAttemptRunsFor(t *testing.T) {
	t.Parallel()

	live := newMPCVault(t)
	runDKG(t, live)
	activateMaterial(live)

	self := live.parties[0]

	cases := map[string]func(i *artifacts.TransactionIntent){
		"another account":   func(i *artifacts.TransactionIntent) { i.AccountID = uuid.New() },
		"another manifest":  func(i *artifacts.TransactionIntent) { i.AccountManifestHash = driftedHash },
		"another key epoch": func(i *artifacts.TransactionIntent) { i.KeyEpoch = 7 },
	}

	for name, bend := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			intent := live.intent(t, "eip155:11155111", 11155111)
			bend(intent)

			self.attempts.use(refusingTransport{t: t})

			_, _, err := live.execution(self).RunSigning(t.Context(), mpc.SigningRequest{
				Attempt: live.attempt(account.AttemptKindSigning), Intent: intent, Quorum: live.quorum(0, 1),
			})
			require.Error(t, err)
			require.ErrorIs(t, err, mpc.ErrManifestMismatch)
		})
	}
}

// A Hub that answers with another signer's encryption key gets no MPC frame at
// all: the roster is verified against the vault manifest's own fingerprints
// before a live attempt exists to send from.
func TestASwappedEncryptionKeyStopsTheCeremonyBeforeAnyFrame(t *testing.T) {
	t.Parallel()

	live := newMPCVault(t)

	// The directory answers for party 1 with party 2's encryption key.
	live.directory.Substitute(live.parties[1].signerID, live.parties[2].encPublic)

	self := live.parties[0]
	self.attempts.use(refusingTransport{t: t})

	manifest := live.account

	_, _, err := live.execution(self).RunDKG(t.Context(), mpc.DKGRequest{
		Attempt: live.attempt(account.AttemptKindDKG), Manifest: &manifest,
	})

	require.ErrorIs(t, err, pairing.ErrRosterUntrusted)
	require.Zero(t, self.attempts.opened.Load(),
		"an attempt was registered under a key the vault manifest never pinned")
}

// Preserve directory error identity and refuse registration before native work.
// The worker, not this adapter, decides whether that error settles the row.
func TestResolveWithAFailingDirectoryLeavesTheAttemptUnopened(t *testing.T) {
	t.Parallel()

	errFakeDirectoryFailure := errors.New("the fake Hub directory refused to answer")

	live := newMPCVault(t)
	self := live.parties[0]

	self.attempts.failDirectory(errFakeDirectoryFailure)

	manifest := live.account

	_, _, err := live.execution(self).RunDKG(t.Context(), mpc.DKGRequest{
		Attempt: live.attempt(account.AttemptKindDKG), Manifest: &manifest,
	})

	require.ErrorIs(t, err, errFakeDirectoryFailure,
		"resolve's own wrapping lost the double's error identity on the way up")
	require.Zero(t, self.attempts.opened.Load(),
		"an attempt was registered despite a Directory refusal -- resolve must fail before Open")
}

// An account whose protocol block this build does not run is refused before a
// single message, and before anything is written.
//
// The suite and the backend version are what an account manifest carries, and
// every attestation this attempt would produce names that manifest by hash --
// so a signer that generated a share under values the account did not declare
// would have written it to disk before anyone found out.
func TestAnAccountThisBuildDoesNotRunIsRefusedBeforeAnyFrame(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		bend func(*artifacts.AccountManifest)
		want error
	}{
		"a suite this build does not link": {
			bend: func(m *artifacts.AccountManifest) {
				m.Protocol.Suite = protocol.SuiteCBMPCEddsaMPACv1
			},
			want: mpc.ErrSuiteUnsupported,
		},
		"a backend version this build is not": {
			bend: func(m *artifacts.AccountManifest) {
				m.Protocol.BackendVersion = "cb-mpc/v0.0.1+cb-mpc-go/v0.0.1"
			},
			want: mpc.ErrManifestMismatch,
		},
		"a backend this build is not": {
			bend: func(m *artifacts.AccountManifest) { m.Protocol.Backend = "somebody-else" },
			want: mpc.ErrManifestMismatch,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			live := newMPCVault(t)
			self := live.parties[0]
			self.attempts.use(refusingTransport{t: t})

			manifest := live.account
			tc.bend(&manifest)

			// The stored row is bent with it: the account this signer
			// committed is what a ceremony reads, and the announced manifest
			// is compared against it. Bending only one of the two would test
			// the drift check instead of the capability check.
			self.bindings.account.Manifest = manifest
			self.bindings.account.AccountManifestHash = account.ManifestHash(manifest)

			_, _, err := live.execution(self).RunDKG(t.Context(), mpc.DKGRequest{
				Attempt: live.attempt(account.AttemptKindDKG), Manifest: &manifest,
			})
			require.Error(t, err)
			require.ErrorIs(t, err, tc.want)
			require.Zero(t, self.attempts.opened.Load(),
				"a ceremony was registered under a protocol block this build does not run")
		})
	}
}

// intent is a structurally valid EVM transfer for this account, with the CAIP-2
// label and the payload's own chain id free to disagree.
func (v *mpcVault) intent(t *testing.T, chainGID string, payloadChainID uint64) *artifacts.TransactionIntent {
	t.Helper()

	payload, err := evm.EncodeIntent(evm.TxIntent{
		ChainID: payloadChainID,
		Action:  evm.ActionTransfer,
		Payment: evm.Payment{Self: &evm.SelfPayment{
			Nonce: 0, GasLimit: 21000,
			MaxFeePerGas: "30000000000", MaxPriorityFeePerGas: "1000000000",
		}},
		To:    "0x000000000000000000000000000000000000dEaD",
		Value: "10000000000000000",
	})
	require.NoError(t, err)

	intent := &artifacts.TransactionIntent{
		Version:             artifacts.IntentVersion,
		IntentID:            uuid.New(),
		AccountID:           v.accountID.UUID(),
		AccountManifestHash: v.accountManifestHash(),
		KeyEpoch:            0,
		ChainGID:            chainGID,
		Kind:                evm.ActionTransfer.Kind(),
		Payload:             payload,
		CreatedAtUnixMs:     v.now.Add(-time.Minute).UnixMilli(),
		ExpiresAtUnixMs:     v.now.Add(time.Hour).UnixMilli(),
	}
	require.NoError(t, intent.Validate(),
		"the fixture intent is structurally valid; only its two chain ids are free to disagree")

	return intent
}

// sepoliaChainID and sponsorAddress are the sponsored fixture's two
// constants. The chain id is the one network chain/evm carries a delegate row
// for, which a sponsored payment requires; the sponsor is an address that is
// deliberately NOT this account's -- self-sponsoring is refused by design,
// so a fixture that named the account itself could
// never produce a plan at all.
const (
	sepoliaChainID  uint64 = 11155111
	sepoliaChainGID        = "eip155:11155111"
	sponsorAddress         = "0x000000000000000000000000000000000000dEaD"
)

// sponsoredIntent is a transfer this account does NOT pay the gas for, on its
// first sponsored use: the payment carries the installation hint, so the plan
// carries two requests rather than one.
//
// The delegate comes from chain/evm's own table rather than being written
// down here: the family refuses a hint naming anything else, and a fixture
// restating the address would pass by agreeing with a copy of itself.
func (v *mpcVault) sponsoredIntent(t *testing.T, chainID uint64) *artifacts.TransactionIntent {
	t.Helper()

	delegate, ok := evm.DelegateFor(chainID)
	require.True(t, ok, "chain %d carries no delegate, so no sponsored payment can be built for it", chainID)

	payload, err := evm.EncodeIntent(evm.TxIntent{
		ChainID: chainID,
		Action:  evm.ActionTransfer,
		Payment: evm.Payment{Sponsored: &evm.SponsoredPayment{
			Sponsor:       sponsorAddress,
			DelegateNonce: 0,
			Authorization: &evm.Authorization{Delegate: delegate.Address, AccountNonce: 1},
		}},
		To:    "0x000000000000000000000000000000000000bEEF",
		Value: "1000000000000000",
	})
	require.NoError(t, err)

	intent := &artifacts.TransactionIntent{
		Version:             artifacts.IntentVersion,
		IntentID:            uuid.New(),
		AccountID:           v.accountID.UUID(),
		AccountManifestHash: v.accountManifestHash(),
		KeyEpoch:            0,
		ChainGID:            sepoliaChainGID,
		Kind:                evm.ActionTransfer.Kind(),
		Payload:             payload,
		CreatedAtUnixMs:     v.now.Add(-time.Minute).UnixMilli(),
		ExpiresAtUnixMs:     v.now.Add(time.Hour).UnixMilli(),
	}
	require.NoError(t, intent.Validate())

	return intent
}

const bitcoinTestnet3ChainGID = "bip122:000000000933ea01ad0ee984209779ba"

func newBitcoinMPCVault(t *testing.T) *mpcVault {
	t.Helper()

	live := newMPCVault(t)
	live.account.AddressFormat = protocol.AddressFormatP2WPKHTestnet
	require.NoError(t, live.account.Validate())

	for _, party := range live.parties {
		party.bindings.account = live.storedAccount(t)
	}

	return live
}

func (v *mpcVault) bitcoinIntent(
	t *testing.T, material *account.Material, inputFormat protocol.AddressFormat, inputCount int,
) *artifacts.TransactionIntent {
	t.Helper()

	chainAccount, err := chain.NewAccount(inputFormat, material.PublicKey)
	require.NoError(t, err)

	inputScript, err := bitcoin.ScriptPubKeyOf(chainAccount)
	require.NoError(t, err)

	recipientKey, err := chain.NewAccount(protocol.AddressFormatP2WPKHTestnet, material.PublicKey)
	require.NoError(t, err)

	recipient, err := bitcoin.DeriveAddress(recipientKey)
	require.NoError(t, err)

	inputs := make([]bitcoin.Input, inputCount)
	for index := range inputs {
		inputs[index] = bitcoin.Input{
			TxID: fmt.Sprintf("%064x", index+1), Vout: uint32(index),
			Amount: 100_000, ScriptPubKey: inputScript,
		}
	}

	payload, err := bitcoin.EncodeIntent(bitcoin.TxIntent{
		Inputs: inputs, To: recipient,
		Amount: uint64(inputCount)*100_000 - 20_000, Change: 10_000,
	})
	require.NoError(t, err)

	intent := &artifacts.TransactionIntent{
		Version: artifacts.IntentVersion, IntentID: uuid.New(), AccountID: v.accountID.UUID(),
		AccountManifestHash: v.accountManifestHash(), KeyEpoch: 0,
		ChainGID: bitcoinTestnet3ChainGID, Kind: bitcoin.ActionTransfer.Kind(), Payload: payload,
		CreatedAtUnixMs: v.now.Add(-time.Minute).UnixMilli(),
		ExpiresAtUnixMs: v.now.Add(time.Hour).UnixMilli(),
	}
	require.NoError(t, intent.Validate())

	return intent
}

// senderOf recovers the address that signed a raw EVM transaction.
//
// It is the one end-to-end check a wrong message, a wrong key or a wrong
// parity bit would fail, and it is deliberately made with go-ethereum's own
// recovery rather than with anything this repository wrote: the question is
// whether the wider world would accept this transaction as this account's.
func senderOf(t *testing.T, raw []byte) string {
	t.Helper()

	var tx types.Transaction

	require.NoError(t, tx.UnmarshalBinary(raw))

	sender, err := types.Sender(types.LatestSignerForChainID(tx.ChainId()), &tx)
	require.NoError(t, err)

	return sender.Hex()
}

// TestTheAccountSelfTestIsUnchanged checks that the self-test of a new
// account attests the values its account row and the challenge give: the
// account, its manifest hash and key epoch, the attempt, the challenge hash
// and the sorted quorum, under a binding of the account and not of a try;
// and that a challenge of another account, manifest, epoch or key is refused
// with the class it always was.
func TestTheAccountSelfTestIsUnchanged(t *testing.T) {
	t.Parallel()

	live := newMPCVault(t)
	results := runDKG(t, live)
	stored := live.parties[0].bindings.account

	attempt := live.attempt(account.AttemptKindActivation)
	quorum := live.quorum(1, 0)
	challenge := live.challenge(attempt, results[0].Material.PublicKey)

	live.wire(0, 1)

	selfTests := make([]mpc.ActivationResult, 2)
	failures := make([]error, 2)

	run(t, 2, func(index int) {
		party := live.parties[1-index]
		selfTests[index], _, failures[index] = live.execution(party).RunActivationSelfTest(
			t.Context(), mpc.ActivationRequest{Attempt: attempt, Challenge: challenge, Quorum: quorum})
	})

	sorted := []uuid.UUID{live.parties[0].signerID.UUID(), live.parties[1].signerID.UUID()}
	if bytes.Compare(sorted[0][:], sorted[1][:]) > 0 {
		sorted[0], sorted[1] = sorted[1], sorted[0]
	}

	for index, result := range selfTests {
		require.NoErrorf(t, failures[index], "quorum member %d failed the self-test", index)

		decoded, err := artifacts.DecodeActivationAttestation(result.Attestation.Canonical)
		require.NoError(t, err)

		require.Equal(t, stored.AccountID.UUID(), decoded.AccountID)
		require.Equal(t, account.PrefixedHash(stored.AccountManifestHash), decoded.AccountManifestHash)
		require.Equal(t, uint64(stored.KeyEpoch), decoded.KeyEpoch)
		require.Equal(t, attempt.AttemptID.UUID(), decoded.AttemptID)
		require.Equal(t, challenge.Hash(), decoded.ChallengeHash)
		require.Equal(t, sorted, decoded.QuorumSignerIDs)
	}

	for _, party := range live.parties[:2] {
		taken := party.attempts.taken()
		require.NotEmpty(t, taken)
		binding := taken[len(taken)-1]
		require.False(t, binding.OfTry, "the account's own self-test was bound as a try's")
		require.Equal(t, uint64(stored.KeyEpoch), binding.KeyEpoch)
		require.Equal(t, live.accountManifestHash(), binding.AccountManifestHash)
	}

	self := live.parties[0]

	for name, refusal := range map[string]struct {
		bend func(c *artifacts.ActivationChallenge)
		err  error
	}{
		"another account":   {func(c *artifacts.ActivationChallenge) { c.AccountID = uuid.New() }, errorz.CeremonyAttestationInvalid},
		"another manifest":  {func(c *artifacts.ActivationChallenge) { c.AccountManifestHash = driftedHash }, errorz.CeremonyAttestationInvalid},
		"another key epoch": {func(c *artifacts.ActivationChallenge) { c.KeyEpoch = 1 }, errorz.CeremonyAttestationInvalid},
		"another key":       {func(c *artifacts.ActivationChallenge) { c.PublicKey = otherKey(t) }, errorz.CeremonyPublicKeyMismatch},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			adopted := live.attempt(account.AttemptKindActivation)
			bent := live.challenge(adopted, results[0].Material.PublicKey)
			refusal.bend(bent)

			// A registry of the subtest's own, so a refusal that reached the
			// wire would report here.
			party := *self
			party.attempts = &liveAttempts{
				self: self.signerID, directory: live.directory, mu: sync.Mutex{}, transport: refusingTransport{t: t},
				bindings: nil, opened: atomic.Int64{}, released: atomic.Int64{}, quiesced: atomic.Int64{},
				directoryErr: nil,
			}

			_, _, err := live.execution(&party).RunActivationSelfTest(t.Context(), mpc.ActivationRequest{
				Attempt: adopted, Challenge: bent, Quorum: live.quorum(0, 1),
			})
			require.ErrorIs(t, err, refusal.err)
		})
	}
}

// TestATrySelfTestSignsWithEveryQuorumOfTheTarget checks that every minimal
// quorum of a try's target version that contains the new holder N runs the
// try's self-test together, each member on its own node and from its own
// rows: the kept holders with their shares of the base, N with the share it
// restored. The quorum's first member receives a signature that verifies
// under the base certificate's key, and every member's attestation verifies
// under its own identity key.
func TestATrySelfTestSignsWithEveryQuorumOfTheTarget(t *testing.T) {
	t.Parallel()

	trial := newTryWorld(t)

	profile, known := keyprofile.For(trial.world.Account.Manifest.Protocol.Suite)
	require.True(t, known)

	for _, quorum := range trial.quorumsWithN(t) {
		challenge, results, failures := trial.selfTest(t, quorum)

		for i, member := range quorum {
			require.NoErrorf(t, failures[i], "member %d of a quorum failed the try's self-test", i)

			decoded, err := artifacts.DecodeActivationAttestation(results[i].Attestation.Canonical)
			require.NoError(t, err)

			decoded.IdentitySignature = results[i].Attestation.IdentitySignature
			require.NoError(t, decoded.Verify(trial.signers[member].party.Identity.IdentityPublicKey))
			require.Equal(t, member.UUID(), decoded.SignerID)
			require.Equal(t, challenge.Hash(), decoded.ChallengeHash)
		}

		require.Empty(t, results[1].QuorumSignature, "a member that is not the result party produced one")

		digest := challenge.Digest()
		require.NoError(
			t,
			profile.Verify(trial.world.Account.Certificate.PublicKey, digest[:], results[0].QuorumSignature),
			"the quorum's signature does not verify under the base certificate's key",
		)
	}
}

// TestTheTryAttestationNamesTheTrysEpoch checks that a kept holder's
// attestation of a try's self-test names the try's key epoch and manifest
// hash, not those of the material it signed with, and that its attempt was
// bound as a try's at that epoch.
func TestTheTryAttestationNamesTheTrysEpoch(t *testing.T) {
	t.Parallel()

	trial := newTryWorld(t)
	quorum := trial.quorumsWithN(t)[0]

	_, results, failures := trial.selfTest(t, quorum)

	kept := slices.IndexFunc(quorum, func(member ids.SignerID) bool { return member != trial.restoration.New.ID })
	require.GreaterOrEqual(t, kept, 0)
	require.NoError(t, failures[kept])

	decoded, err := artifacts.DecodeActivationAttestation(results[kept].Attestation.Canonical)
	require.NoError(t, err)

	require.Zero(t, trial.world.Account.Certificate.KeyEpoch, "the kept holder's material is not of key epoch 0")
	require.Equal(t, uint64(1), decoded.KeyEpoch, "the attestation names the material's epoch, not the try's")
	require.Equal(t, trial.restoration.Manifest.Hash(), decoded.AccountManifestHash)
	require.NotEqual(t, trial.world.Account.Manifest.Hash(), decoded.AccountManifestHash)

	bindings := trial.signers[quorum[kept]].attempts.taken()
	require.Len(t, bindings, 1)
	require.True(t, bindings[0].OfTry)
	require.Equal(t, uint64(1), bindings[0].KeyEpoch)
	require.Equal(t, trial.restoration.Manifest.Hash(), bindings[0].AccountManifestHash)
}
