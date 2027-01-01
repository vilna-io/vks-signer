package mpcattempt_test

import (
	"bytes"
	"context"
	"testing"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/mpcattempt"
)

// An attempt runs under exactly two immutable manifests, and every input the
// native half derives -- the roster, the fingerprints it checks, the access
// rule, the suite, the address it attests -- comes out of one of them. So the
// FIRST thing an attempt proves is that the manifests it is about to read are
// the ones its own row names, all the way along the chain: the attempt names
// an account, the account row names a vault, and the account manifest names a
// vault HASH.
//
// The refusals below are MANIFEST_MISMATCH rather than STORAGE_FAILURE, and
// the difference decides the attempt's fate: the Postgres adapter attaches
// STORAGE_FAILURE to every repository error, including a connection reset, so
// classifying these as storage would either make a transient fault permanent
// or make a genuinely drifted row retryable forever.
func TestACommitmentThatDriftedFromItsAttemptIsRefusedAsAManifestMismatch(t *testing.T) {
	t.Parallel()

	cases := map[string]func(t *testing.T, live *mpcVault, adopted *account.Attempt){
		"no account row at all": func(_ *testing.T, live *mpcVault, _ *account.Attempt) {
			live.parties[0].bindings.account = nil
		},
		"an account manifest that no longer hashes to the column beside it": func(
			_ *testing.T, live *mpcVault, _ *account.Attempt,
		) {
			live.parties[0].bindings.account.AccountManifestHash = bareDriftedHash
		},
		"an attempt that runs another key epoch": func(
			_ *testing.T, _ *mpcVault, adopted *account.Attempt,
		) {
			adopted.KeyEpoch = 7
		},
		"no vault row at all": func(_ *testing.T, live *mpcVault, _ *account.Attempt) {
			live.parties[0].bindings.vault = nil
		},
		"a vault this signer has not accepted": func(_ *testing.T, live *mpcVault, _ *account.Attempt) {
			live.parties[0].bindings.vault.State = vault.StateInvited
		},
		"a vault manifest that no longer hashes to the column beside it": func(
			_ *testing.T, live *mpcVault, _ *account.Attempt,
		) {
			live.parties[0].bindings.vault.VaultHash = driftedHash
		},
		"an account manifest that names another vault": func(
			t *testing.T, live *mpcVault, _ *account.Attempt,
		) {
			t.Helper()

			manifest := live.account
			manifest.VaultHash = driftedHash

			live.parties[0].bindings.account.Manifest = manifest
			live.parties[0].bindings.account.AccountManifestHash = account.ManifestHash(manifest)
		},
	}

	for name, bend := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			live := newMPCVault(t)
			self := live.parties[0]
			adopted := live.attempt(account.AttemptKindActivation)

			bend(t, live, adopted)

			order := newRecorder()

			execution := mpcattempt.NewExecution(mpcattempt.ExecutionDependencies{
				Backend:  recordingBackend{into: order, key: nil},
				Attempts: recordingAttempts{into: order, directory: live.directory},
				Bindings: self.bindings,
				Custody:  passthroughCustody{},
				Identity: self,
				Chains:   executionChains,
				Now:      live.clock(),
			})

			_, _, err := execution.RunActivationSelfTest(t.Context(), mpc.ActivationRequest{
				Attempt: adopted, Challenge: live.challenge(adopted, otherKey(t)), Quorum: live.quorum(0, 1),
			})
			require.Error(t, err)
			require.ErrorIs(t, err, mpc.ErrManifestMismatch,
				"a drifted commitment produced an unexpected failure")
			require.Empty(t, order.taken(), "a drifted commitment resolved peers or started computing")
		})
	}
}

// The key generation runs from the manifest the Hub ANNOUNCED as well as from
// the row this signer committed, so it needs one comparison the other two
// kinds get for free: the announced manifest is the one this attempt was
// adopted under.
//
// Without it a drifted announcement would resolve peers against one manifest
// and stamp every envelope with the hash of another, which the peers then
// refuse as an invalid envelope -- a ceremony that fails with no diagnosable
// cause anywhere.
func TestAKeyGenerationRefusesAManifestThatDriftedFromItsAttempt(t *testing.T) {
	t.Parallel()

	live := newMPCVault(t)
	self := live.parties[0]

	announced := live.account
	announced.ExpiresAtUnixMs += 1000

	order := newRecorder()

	execution := mpcattempt.NewExecution(mpcattempt.ExecutionDependencies{
		Backend:  recordingBackend{into: order, key: nil},
		Attempts: recordingAttempts{into: order, directory: live.directory},
		Bindings: self.bindings,
		Custody:  passthroughCustody{},
		Identity: self,
		Chains:   executionChains,
		Now:      live.clock(),
	})

	_, _, err := execution.RunDKG(t.Context(), mpc.DKGRequest{
		Attempt: live.attempt(account.AttemptKindDKG), Manifest: &announced,
	})
	require.Error(t, err)
	require.ErrorIs(t, err, mpc.ErrManifestMismatch)
	require.Empty(t, order.taken(), "a drifted manifest resolved peers or started computing")
}

// A key generation runs only for an account at key epoch 0. Admission refuses
// a manifest above it; an account row above it that reached the native half
// all the same is refused there too, before any peer is resolved or anything
// is computed, though attempt, row and announcement agree on the epoch.
func TestAKeyGenerationRefusesAnAccountAboveKeyEpochZero(t *testing.T) {
	t.Parallel()

	live := newMPCVault(t)
	self := live.parties[0]

	live.account.KeyEpoch = 1
	self.bindings.account = live.storedAccount(t)

	order := newRecorder()

	execution := mpcattempt.NewExecution(mpcattempt.ExecutionDependencies{
		Backend:  recordingBackend{into: order, key: nil},
		Attempts: recordingAttempts{into: order, directory: live.directory},
		Bindings: self.bindings,
		Custody:  passthroughCustody{},
		Identity: self,
		Chains:   executionChains,
		Now:      live.clock(),
	})

	adopted := live.attempt(account.AttemptKindDKG)
	adopted.KeyEpoch = 1
	announced := live.account

	_, _, err := execution.RunDKG(t.Context(), mpc.DKGRequest{Attempt: adopted, Manifest: &announced})
	require.Error(t, err)
	require.ErrorIs(t, err, mpc.ErrManifestMismatch)
	require.ErrorContains(t, err, "key epoch 1")
	require.Empty(t, order.taken(), "a key generation above key epoch 0 resolved peers or started computing")
}

// bareDriftedHash is the storage spelling of a digest nothing here derives:
// the accounts table stores the bare hex half.
const bareDriftedHash = "1111111111111111111111111111111111111111111111111111111111111111"

// forgingBackend answers a self-test with a signature over nothing: the shape
// an untrusted or broken backend returns when the protocol appeared to run.
type forgingBackend struct {
	value []byte
}

func (forgingBackend) Descriptors() []mpc.Descriptor { return recordingBackend{}.Descriptors() }

func (forgingBackend) CreateShare(
	context.Context, mpc.CreateShareRequest, mpcattempt.Transport,
) (mpc.CreateShareResult, error) {
	return mpc.CreateShareResult{Material: nil, PublicKey: nil, LibrarySessionID: nil}, nil
}

func (forgingBackend) ChangeAccess(
	context.Context, mpc.ChangeAccessRequest, mpc.Material, mpcattempt.Transport,
) (mpc.ChangeAccessResult, error) {
	return mpc.ChangeAccessResult{}, nil
}

func (forgingBackend) OwnPublicShare(context.Context, mpc.Material) ([]byte, error) { return nil, nil }

func (forgingBackend) PublicKey(context.Context, protocol.Suite, mpc.Material) ([]byte, error) {
	return nil, nil
}

func (b forgingBackend) SignDigests(
	context.Context, mpc.SignDigestsRequest, mpc.Material, mpcattempt.Transport,
) ([]chain.Signature, error) {
	return []chain.Signature{{Index: 0, Value: b.value}}, nil
}

// The activation self-test VERIFIES what the backend handed it, against the
// account's own public key, before reporting a quorum signature.
//
// The whole point of the self-test is proving the freshly generated key can
// sign; a result nobody verified proves only that the protocol ran to the end,
// and the certificate built on it would carry a quorum signature that verifies
// under nothing.
func TestTheActivationSelfTestVerifiesWhatTheBackendHandedIt(t *testing.T) {
	t.Parallel()

	live := newMPCVault(t)
	self := live.parties[0]
	adopted := live.attempt(account.AttemptKindActivation)

	accountKey, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	publicKey := accountKey.PubKey().SerializeUncompressed()

	self.bindings.material = &account.Material{
		AccountID: live.accountID, KeyEpoch: 0, State: account.MaterialStateActive,
		PublicKey:      publicKey,
		Suite:          live.account.Suite,
		OwnPublicShare: []byte{0x02, 0x01},
		SealedBytes: secret.Sealed{
			KDFVersion: 1, WrappedDEK: []byte{0x01}, DEKNonce: []byte{0x02},
			Nonce: []byte{0x03}, Ciphertext: []byte{0x04},
		}.Encode(),
	}

	// A well-formed signature over ANOTHER message: it parses, so nothing but
	// the verification itself can refuse it.
	elsewhere := ecdsa.Sign(accountKey, bytes.Repeat([]byte{0x99}, 32)).Serialize()

	execution := mpcattempt.NewExecution(mpcattempt.ExecutionDependencies{
		Backend:  forgingBackend{value: elsewhere},
		Chains:   executionChains,
		Attempts: recordingAttempts{into: newRecorder(), directory: live.directory},
		Bindings: self.bindings,
		Custody:  passthroughCustody{},
		Identity: self,
		Now:      live.clock(),
	})

	_, _, err = execution.RunActivationSelfTest(t.Context(), mpc.ActivationRequest{
		Attempt: adopted, Challenge: live.challenge(adopted, publicKey), Quorum: live.quorum(0, 1),
	})
	require.Error(t, err, "a signature over another message passed this account's self-test")
	require.ErrorIs(t, err, errorz.CeremonyAttestationInvalid)
}
