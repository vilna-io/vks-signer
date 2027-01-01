package mpcattempt_test

import (
	"bytes"
	"context"
	"sync"
	"testing"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/mpcattempt"
)

// recorder is the order every step of one attempt happened in.
type recorder struct {
	mu    sync.Mutex
	steps []string
}

func newRecorder() *recorder { return &recorder{mu: sync.Mutex{}, steps: nil} }

func (r *recorder) step(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.steps = append(r.steps, name)
}

func (r *recorder) taken() []string {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]string(nil), r.steps...)
}

// runContextKey distinguishes the attempt's context from its caller's.
type runContextKey struct{}

// recordingAttempts is the registry, recording when the attempt became live.
type recordingAttempts struct {
	into      *recorder
	directory mpcattempt.Directory
}

func (a recordingAttempts) Directory() (mpcattempt.Directory, error) {
	a.into.step("resolve")

	return a.directory, nil
}

func (a recordingAttempts) Open(
	_ context.Context, _ mpc.AttemptBinding, _ pairing.Roster, _ ids.SignerID,
) (mpcattempt.OpenedAttempt, error) {
	a.into.step("register")

	return mpcattempt.OpenedAttempt{
		Transport: nil,
		Context:   context.WithValue(context.Background(), runContextKey{}, true),
		Quiesce:   func() {},
		Release:   func() {},
	}, nil
}

// recordingBackend is the crypto adapter, recording when the computation began.
//
// It reports the REAL build's descriptors: what the capability check compares
// an account manifest against is a property of the binary, and a double that
// invented its own would make every fixture manifest unrunnable or every
// manifest runnable, neither of which is the question these tests ask.
type recordingBackend struct {
	into *recorder
	key  []byte

	// onCreateShare and onSignDigests, when set, are handed the context the
	// corresponding call actually received. Every test but
	// TestTheNativeCallRunsUnderTheRunsOwnContext leaves both nil, so nothing
	// about their own behaviour changes.
	onCreateShare func(context.Context)
	onSignDigests func(context.Context)

	// onCreateShareRequest and onSignDigestsRequest, when set, are handed
	// the request the corresponding call received.
	onCreateShareRequest func(mpc.CreateShareRequest)
	onSignDigestsRequest func(mpc.SignDigestsRequest)
}

func (recordingBackend) Descriptors() []mpc.Descriptor { return cbmpc.New().Descriptors() }

func (b recordingBackend) CreateShare(
	ctx context.Context, req mpc.CreateShareRequest, _ mpcattempt.Transport,
) (mpc.CreateShareResult, error) {
	b.into.step("compute")

	if b.onCreateShare != nil {
		b.onCreateShare(ctx)
	}

	if b.onCreateShareRequest != nil {
		b.onCreateShareRequest(req)
	}

	return mpc.CreateShareResult{
		Material:         secret.WrapBuf([]byte("a share")),
		PublicKey:        b.key,
		LibrarySessionID: bytes.Repeat([]byte{0x5a}, 32),
	}, nil
}

func (b recordingBackend) SignDigests(
	ctx context.Context, req mpc.SignDigestsRequest, _ mpc.Material, _ mpcattempt.Transport,
) ([]chain.Signature, error) {
	b.into.step("sign")

	if b.onSignDigests != nil {
		b.onSignDigests(ctx)
	}

	if b.onSignDigestsRequest != nil {
		b.onSignDigestsRequest(req)
	}

	return nil, nil
}

func (recordingBackend) ChangeAccess(
	context.Context, mpc.ChangeAccessRequest, mpc.Material, mpcattempt.Transport,
) (mpc.ChangeAccessResult, error) {
	return mpc.ChangeAccessResult{}, nil
}

// OwnPublicShare answers with the compressed form of the account key: a
// valid point, which is all the attestation's own checks ask of it. With no
// key it answers nothing, as the fixtures that never reach the attestation
// expect.
func (b recordingBackend) OwnPublicShare(context.Context, mpc.Material) ([]byte, error) {
	b.into.step("own public share")

	if b.key == nil {
		return nil, nil
	}

	key, err := secp256k1.ParsePubKey(b.key)
	if err != nil {
		return nil, err
	}

	return key.SerializeCompressed(), nil
}

// PublicKey answers with the backend's account key, which is all a caller
// compares it with.
func (b recordingBackend) PublicKey(context.Context, protocol.Suite, mpc.Material) ([]byte, error) {
	b.into.step("public key")

	return b.key, nil
}

// recordingCustody is passthroughCustody, recording when the share was
// sealed.
type recordingCustody struct {
	passthroughCustody

	into *recorder
}

func (c recordingCustody) Seal(
	ctx context.Context, binding domainsigner.MaterialBinding, plaintext *secret.Buf,
) (secret.Sealed, error) {
	c.into.step("seal")

	return c.passthroughCustody.Seal(ctx, binding, plaintext)
}

// passthroughCustody seals by copying: what is under test is the order, not
// the encryption.
type passthroughCustody struct{}

func (passthroughCustody) Seal(
	_ context.Context, _ domainsigner.MaterialBinding, plaintext *secret.Buf,
) (secret.Sealed, error) {
	return secret.Sealed{KDFVersion: 1, Ciphertext: append([]byte(nil), plaintext.Bytes()...)}, nil
}

func (passthroughCustody) Open(
	context.Context, domainsigner.MaterialBinding, secret.Sealed,
) (*secret.Buf, error) {
	return secret.WrapBuf(nil), nil
}

// doubledExecution is one party wired to the recording backend, so a test can
// assert what happened BEFORE the computation was reached.
func doubledExecution(t *testing.T, live *mpcVault, order *recorder) *mpcattempt.Execution {
	t.Helper()

	accountKey, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	return mpcattempt.NewExecution(mpcattempt.ExecutionDependencies{
		Backend:  recordingBackend{into: order, key: accountKey.PubKey().SerializeUncompressed()},
		Attempts: recordingAttempts{into: order, directory: live.directory},
		Bindings: live.parties[0].bindings,
		Custody:  recordingCustody{passthroughCustody: passthroughCustody{}, into: order},
		Identity: live.parties[0],
		Chains:   executionChains,
		Now:      live.clock(),
	})
}

// The attempt is LIVE before the computation starts, and that ordering is the
// whole of the guarantee this signer gives a faster peer.
//
// cb-mpc broadcasts its first round-message from inside CreateShare. If the
// registry learned about the attempt only afterwards, this signer's own first
// envelope would be on the wire while an envelope coming back had nothing to
// be judged against.
func TestTheAttemptIsRegisteredBeforeTheComputationBegins(t *testing.T) {
	t.Parallel()

	order := newRecorder()
	live := newMPCVault(t)
	manifest := live.account

	_, _, err := doubledExecution(t, live, order).RunDKG(t.Context(), mpc.DKGRequest{
		Attempt: live.attempt(account.AttemptKindDKG), Manifest: &manifest,
	})
	require.NoError(t, err)

	taken := order.taken()
	require.GreaterOrEqual(t, len(taken), 3, "the execution took fewer steps than resolve, register and compute")
	require.Equal(t, []string{"resolve", "register", "compute"}, taken[:3],
		"the computation began before the attempt was live")
}

// The public part of this signer's share is read from the plaintext share the
// computation returned and before that share is sealed, so the library call
// never runs while the custody gate is held.
func TestTheOwnPublicShareIsReadBeforeTheShareIsSealed(t *testing.T) {
	t.Parallel()

	order := newRecorder()
	live := newMPCVault(t)
	manifest := live.account

	_, _, err := doubledExecution(t, live, order).RunDKG(t.Context(), mpc.DKGRequest{
		Attempt: live.attempt(account.AttemptKindDKG), Manifest: &manifest,
	})
	require.NoError(t, err)

	require.Equal(t, []string{"resolve", "register", "compute", "own public share", "seal"}, order.taken())
}
