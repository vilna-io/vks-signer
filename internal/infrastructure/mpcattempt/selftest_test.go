package mpcattempt_test

import (
	"context"
	"sync"
	"testing"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/infrastructure/mpcattempt"
)

// The branching of a self-test above key epoch zero against a backend that
// stands in for the library: which share it opens, under which version, and
// what it hands the library. A self-test against the real library is the
// worker's live test.

// signingBackend answers a signature as a party that is not the result
// party does, with none, and keeps what it was asked.
type signingBackend struct {
	forgingBackend

	mu      sync.Mutex
	request mpc.SignDigestsRequest
	calls   int
}

func (b *signingBackend) SignDigests(
	_ context.Context, request mpc.SignDigestsRequest, _ mpc.Material, _ mpcattempt.Transport,
) ([]chain.Signature, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.request, b.calls = request, b.calls+1

	return nil, nil
}

// changeSelfTestOf is the self-test of the new share of a change of the
// fixture's account at key epoch 1 under the fixture's version, by party 0
// and party 1, with party 0's share at key epoch 1 in state, sealed under its
// own custodian.
func changeSelfTestOf(
	t *testing.T, live *mpcVault, party *mpcParty, state account.MaterialState,
) mpc.ActivationRequest {
	t.Helper()

	manifest := live.account
	manifest.KeyEpoch = 1

	sealed, err := party.custody.Seal(t.Context(), domainsigner.MaterialBinding{
		AccountID: live.accountID, KeyEpoch: 1, Suite: manifest.Suite,
	}, secret.WrapBuf([]byte("the new share")))
	require.NoError(t, err)

	encoded := sealed.Encode()

	key, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	publicKey := key.PubKey().SerializeUncompressed()
	party.bindings.material = &account.Material{
		AccountID: live.accountID, KeyEpoch: 1, State: state, Suite: manifest.Suite, PublicKey: publicKey,
		SealedBytes: encoded, SealedHash: artifact.Hash(encoded),
	}

	attempt := live.attempt(account.AttemptKindActivation)
	attempt.KeyEpoch = 1

	challenge := live.challenge(attempt, publicKey)
	challenge.KeyEpoch, challenge.AccountManifestHash = 1, manifest.Hash()

	return mpc.ActivationRequest{
		Attempt: attempt, Challenge: challenge, Quorum: live.quorum(0, 1),
		Under: &mpc.SelfTestUnder{Manifest: &manifest, Version: live.vault},
	}
}

// A self-test above key epoch zero signs with the share at its key epoch in
// state pending or accepted, under the run's manifest and version, with the
// quorum as it was handed: the attestation names the run's manifest, and
// the share's state is what it was.
func TestASelfTestOfAChangeSignsWithTheNewShareUnderTheRunsVersion(t *testing.T) {
	t.Parallel()

	for _, state := range []account.MaterialState{account.MaterialStatePending, account.MaterialStateAccepted} {
		live := newMPCVault(t)
		party := live.parties[0]
		request := changeSelfTestOf(t, live, party, state)
		backend := &signingBackend{}

		result, release, err := live.executionOver(party, backend).RunActivationSelfTest(t.Context(), request)
		require.NotNil(t, release)
		release()
		require.NoError(t, err, "state %s", state)

		require.Equal(t, 1, backend.calls)
		require.Equal(t, request.Quorum, backend.request.Quorum, "the quorum was not handed as it came")
		require.Equal(t, live.vault.Hash(), backend.request.Version.Hash())
		require.Equal(t, state, party.bindings.material.State, "the self-test changed the share's state")
		require.NotEmpty(t, result.Attestation.Canonical)

		taken := party.attempts.taken()
		require.Len(t, taken, 1)
		require.Equal(t, request.Under.Manifest.Hash(), taken[0].AccountManifestHash)
		require.Equal(t, uint64(1), taken[0].KeyEpoch)
	}
}

// A self-test above key epoch zero never signs with an active share, which
// is the share of another state than the one under test, and one whose
// version the node has left runs nothing: no share is opened, no attempt
// registered, the library is not reached.
func TestASelfTestOfAChangeOpensNoOtherShareAndNoLeftVersion(t *testing.T) {
	t.Parallel()

	active := newMPCVault(t)
	party := active.parties[0]
	request := changeSelfTestOf(t, active, party, account.MaterialStateActive)
	backend := &signingBackend{}

	_, _, err := active.executionOver(party, backend).RunActivationSelfTest(t.Context(), request)
	require.ErrorIs(t, err, mpc.ErrMaterialUnusable)
	require.Zero(t, backend.calls)
	require.Empty(t, party.attempts.taken())

	left := newMPCVault(t)
	party = left.parties[0]
	request = changeSelfTestOf(t, left, party, account.MaterialStatePending)
	party.bindings.vault.State = vault.StateRejected
	backend = &signingBackend{}

	_, _, err = left.executionOver(party, backend).RunActivationSelfTest(t.Context(), request)
	require.ErrorIs(t, err, mpc.ErrVersionLeft)
	require.Zero(t, backend.calls)
	require.Empty(t, party.attempts.taken())
}
