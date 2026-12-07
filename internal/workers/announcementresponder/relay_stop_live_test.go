package announcementresponder_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	entrypoint "github.com/vilna-io/vks-signer/internal/entrypoints/signer"
	"github.com/vilna-io/vks-signer/internal/infrastructure/cbmpc"
	"github.com/vilna-io/vks-signer/internal/infrastructure/mpcattempt"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
	"github.com/vilna-io/vks-signer/pkg/secretbuf"
)

// recordingCustody retains the plaintext buffer returned by real custody so
// tests can verify it is cleared when execution returns, not at lease expiry.
type recordingCustody struct {
	inner mpcattempt.MaterialCustody
	last  *secretbuf.Buf
}

func (c *recordingCustody) Seal(
	ctx context.Context, binding domainsigner.MaterialBinding, plaintext *secretbuf.Buf,
) (secret.Sealed, error) {
	return c.inner.Seal(ctx, binding, plaintext)
}

func (c *recordingCustody) Open(
	ctx context.Context, binding domainsigner.MaterialBinding, sealed secret.Sealed,
) (*secretbuf.Buf, error) {
	plaintext, err := c.inner.Open(ctx, binding, sealed)
	c.last = plaintext

	return plaintext, err
}

// Shutdown between share resolution and Relay.Open must prevent registration
// and clear decrypted material promptly, rather than retain it until lease expiry.
// The wrapper calls Stop just before the real Open; discovery and decryption
// remain real even though Stop also withdraws discovery.
func TestAShutdownRaceBetweenResolveAndOpenZeroesTheShare(t *testing.T) {
	t.Parallel()

	live := newRelayVault(t, directLink)
	dkgAttempt := live.attempt()
	relayRunDKG(t, live, dkgAttempt)

	subject := live.parties[0]

	// The SAME custody subject.execution already uses, not a fresh one: the
	// material relayRunDKG just sealed was sealed under that instance's own
	// master key, and a second, independently generated custody could never
	// open it.
	recorder := &recordingCustody{inner: subject.custody, last: nil}

	execution := mpcattempt.NewExecution(mpcattempt.ExecutionDependencies{
		Backend:  entrypoint.NewMPCBackend(cbmpc.New()),
		Attempts: stopBeforeOpen{Attempts: entrypoint.NewNativeAttempts(subject.relay), relay: subject.relay},
		Bindings: subject.bindings,
		Custody:  recorder,
		Identity: subject,
		Chains:   testChains,
		Now:      productNow,
	})

	activationAttempt := &account.Attempt{
		AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())),
		AccountID: ids.AccountID(live.accountID),
		KeyEpoch:  0,
		Kind:      account.AttemptKindActivation,
		State:     account.AttemptStateRunning,
		ExpiresAt: productNow().Add(time.Hour),
	}

	challenge := &artifacts.ActivationChallenge{
		Version:             artifacts.ActivationChallengeVersion,
		AccountID:           live.accountID,
		AccountManifestHash: live.accountM.Hash(),
		KeyEpoch:            0,
		AttemptID:           activationAttempt.AttemptID.UUID(),
		PublicKey:           subject.bindings.material.PublicKey,
		Nonce:               bytes.Repeat([]byte{0x3c}, 32),
	}

	quorum := []ids.SignerID{live.parties[0].signerID, live.parties[1].signerID}

	// release is nil: Open never registered anything for this call to free
	// (AttemptExecution's own doc) -- Stop refused it before Open ran.
	_, _, err := execution.RunActivationSelfTest(t.Context(), mpc.ActivationRequest{
		Attempt: activationAttempt, Challenge: challenge, Quorum: quorum,
	})

	require.Error(t, err, "a call Open refused for a stopped relay reported success")
	require.ErrorIs(t, err, workersannouncementresponder.ErrRelayStopped,
		"the refusal was not Relay.Open's stopped check")

	require.NotNil(t, recorder.last, "the share was never opened, so this test proved nothing about zeroing it")
	require.NotZero(t, recorder.last.Len(), "an opened share of zero length proves nothing about zeroing")

	for _, b := range recorder.last.Bytes() {
		require.Zero(t, b, "the share survived RunActivationSelfTest's return unzeroed")
	}
}

// Only the shutdown instant is controlled; registration uses the real relay.
type stopBeforeOpen struct {
	mpcattempt.Attempts

	relay *workersannouncementresponder.Relay
}

func (s stopBeforeOpen) Open(
	ctx context.Context, binding mpc.AttemptBinding, roster pairing.Roster, self ids.SignerID,
) (mpcattempt.OpenedAttempt, error) {
	s.relay.Stop()

	return s.Attempts.Open(ctx, binding, roster, self)
}
