package account_service_test

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"

	accountservice "github.com/vilna-io/vks-signer/internal/app/account_service"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
)

// An ACTIVE epoch does not go back to SELF_TESTED.
//
// A hostile Hub may announce a fresh ActivationRequest for an epoch that is
// already ACTIVE: the invitation is still inside its window, the axes still
// match, and one self-test per minimal quorum is legitimate by design, so
// nothing on the path refuses it. The self-test then succeeds and its outcome
// writes SELF_TESTED over ACTIVE unconditionally -- freeing the partial unique
// index that admits one ACTIVE epoch per account key, and making the epoch row
// disagree with the account projection that stays ACTIVE beside it.
//
// The rule is written where the write is, so no caller can forget it.
func TestMoveEpochRefusesBackwardTransition(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	live.seedMaterial(t, seeded)

	certification := live.certification(seeded, []byte("the certificate bytes"))
	_, err := live.ceremonies.Accept(t.Context(), certification)
	require.NoError(t, err)

	require.NoError(t, live.ceremonies.Activate(t.Context(), accountservice.Activation{
		AccountID:       seeded.accountID,
		KeyEpoch:        0,
		CertificateHash: certification.CertificateHash,
		PublicKey:       append([]byte{0x04}, bytes.Repeat([]byte{0x07}, 64)...),
		Address:         "0x00112233445566778899aabbccddeeff00112233",
	}))

	replayed := live.seedAttempt(t, seeded, account.AttemptKindActivation, account.AttemptStateRunning)

	_, err = live.ceremonies.Succeed(t.Context(), accountservice.Outcome{
		AttemptID: replayed,
		Response: artifact.Response{
			Canonical: []byte("attestation"), IdentitySignature: []byte("signature"), QuorumSignature: nil,
		},
		Material: nil, EpochState: account.EpochStateSelfTested, AuditEvent: audit.EventActivationSigned,
	})
	require.Error(t, err, "an activated epoch was moved back to SELF_TESTED")

	epoch, err := live.ceremonies.Epoch(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Equal(t, account.EpochStateActive, epoch.State, "the epoch regressed anyway")
}

// The forward direction still moves, so the guard is an ordering rather than a
// refusal of every write.
func TestMoveEpochStillAdvancesForward(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	attempt := live.seedAttempt(t, seeded, account.AttemptKindActivation, account.AttemptStateRunning)

	_, err := live.ceremonies.Succeed(t.Context(), accountservice.Outcome{
		AttemptID: attempt,
		Response: artifact.Response{
			Canonical: []byte("attestation"), IdentitySignature: []byte("signature"), QuorumSignature: nil,
		},
		Material: nil, EpochState: account.EpochStateSelfTested, AuditEvent: audit.EventActivationSigned,
	})
	require.NoError(t, err)

	epoch, err := live.ceremonies.Epoch(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Equal(t, account.EpochStateSelfTested, epoch.State)
}
