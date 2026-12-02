package mpcattempt_test

import (
	"context"
	"testing"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/mpcattempt"
)

// announcementContextKey tags the context each subtest below passes to
// RunDKG/RunSigning/RunActivationSelfTest, so a captured context can be told
// apart from the one recordingAttempts.Open hands back as the run's own
// (runContextKey, order_test.go).
type announcementContextKey struct{}

// caughtContext captures a native call's context by method value rather than
// by closure, so recordingBackend's hooks take no context-typed function
// literal for fatcontext to flag.
type caughtContext struct {
	ctx context.Context //nolint:containedctx // this test's whole subject is which context a call received; not a request-scoped value smuggled through production code.
}

func (c *caughtContext) catch(ctx context.Context) { c.ctx = ctx }

// runContextExecution wires one party's Execution over the recording
// doubles, with hooks that capture the context CreateShare and SignDigests
// actually received. Every field mirrors doubledExecution (order_test.go);
// duplicated rather than shared because that helper takes no hooks and every
// other test built on it needs none.
func runContextExecution(
	t *testing.T, live *mpcVault, order *recorder, onCreateShare, onSignDigests func(context.Context),
) *mpcattempt.Execution {
	t.Helper()

	accountKey, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)

	return mpcattempt.NewExecution(mpcattempt.ExecutionDependencies{
		Backend: recordingBackend{
			into: order, key: accountKey.PubKey().SerializeUncompressed(),
			onCreateShare: onCreateShare, onSignDigests: onSignDigests,
		},
		Attempts: recordingAttempts{into: order, directory: live.directory},
		Bindings: live.parties[0].bindings,
		Custody:  passthroughCustody{},
		Identity: live.parties[0],
		Chains:   executionChains,
		Now:      live.clock(),
	})
}

// requireRanUnderTheRunContext is the shared assertion: the captured context
// must be the one recordingAttempts.Open produced, not the announcement this
// subtest tagged its own call with.
func requireRanUnderTheRunContext(seen context.Context, t *testing.T, whichCall string) {
	t.Helper()

	require.NotNil(t, seen, "%s was never called", whichCall)
	require.Nil(t, seen.Value(announcementContextKey{}),
		"%s ran under the announcement's context instead of the run's", whichCall)
	require.NotNil(t, seen.Value(runContextKey{}),
		"%s did not run under the context Open returned", whichCall)
}

// Native calls and result writes use the attempt's context, not the shorter-lived
// announcement context. Check each execution kind with distinct contexts.
func TestTheNativeCallRunsUnderTheRunsOwnContextForEveryKind(t *testing.T) {
	t.Parallel()

	t.Run("DKG", func(t *testing.T) {
		t.Parallel()

		order := newRecorder()
		live := newMPCVault(t)
		manifest := live.account

		var caught caughtContext

		execution := runContextExecution(t, live, order, caught.catch, nil)

		announced := context.WithValue(t.Context(), announcementContextKey{}, true)

		_, _, err := execution.RunDKG(announced, mpc.DKGRequest{
			Attempt: live.attempt(account.AttemptKindDKG), Manifest: &manifest,
		})
		require.NoError(t, err)

		requireRanUnderTheRunContext(caught.ctx, t, "CreateShare")
	})

	t.Run("signing", func(t *testing.T) {
		t.Parallel()

		order := newRecorder()
		live := newMPCVault(t)
		manifest := live.account

		var caught caughtContext

		execution := runContextExecution(t, live, order, nil, caught.catch)

		generated, _, err := execution.RunDKG(t.Context(), mpc.DKGRequest{
			Attempt: live.attempt(account.AttemptKindDKG), Manifest: &manifest,
		})
		require.NoError(t, err)

		live.parties[0].bindings.material = generated.Material
		live.parties[0].bindings.material.State = account.MaterialStateActive

		announced := context.WithValue(t.Context(), announcementContextKey{}, true)

		_, _, err = execution.RunSigning(announced, mpc.SigningRequest{
			Attempt: live.attempt(account.AttemptKindSigning),
			Intent:  live.intent(t, "eip155:11155111", 11155111),
			Quorum:  live.quorum(0, 1),
		})
		require.NoError(t, err)

		requireRanUnderTheRunContext(caught.ctx, t, "SignDigests")
	})

	t.Run("activation self-test", func(t *testing.T) {
		t.Parallel()

		order := newRecorder()
		live := newMPCVault(t)
		manifest := live.account

		var caught caughtContext

		execution := runContextExecution(t, live, order, nil, caught.catch)

		generated, _, err := execution.RunDKG(t.Context(), mpc.DKGRequest{
			Attempt: live.attempt(account.AttemptKindDKG), Manifest: &manifest,
		})
		require.NoError(t, err)

		live.parties[0].bindings.material = generated.Material
		live.parties[0].bindings.material.State = account.MaterialStateActive

		adopted := live.attempt(account.AttemptKindActivation)
		announced := context.WithValue(t.Context(), announcementContextKey{}, true)

		_, _, err = execution.RunActivationSelfTest(announced, mpc.ActivationRequest{
			Attempt:   adopted,
			Challenge: live.challenge(adopted, live.parties[0].bindings.material.PublicKey),
			Quorum:    live.quorum(0, 1),
		})
		require.NoError(t, err)

		requireRanUnderTheRunContext(caught.ctx, t, "SignDigests")
	})
}
