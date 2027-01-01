//nolint:testpackage // checks the unexported reason tables and the answer encoder.
package hubclient

import (
	"bytes"
	"strings"
	"testing"

	"buf.build/go/protovalidate"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

const encodedHash = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

// Each reason set is paired with its wire set exactly once, both ways: a
// product reason without a wire value would be an answer the encoder refuses,
// and a wire value without a product reason is one this node can never say.
func TestEveryReasonHasOneWireValue(t *testing.T) {
	t.Parallel()

	require.Len(t, notYetReasons, len(pairing.NotYetReasonValues()))
	require.Len(t, refusalReasons, len(pairing.RefusalReasonValues()))

	for _, reason := range pairing.NotYetReasonValues() {
		_, err := encodeNotYetReason(reason)
		require.NoError(t, err, "not-yet reason %s has no wire value", reason)
	}

	for _, reason := range pairing.RefusalReasonValues() {
		_, err := encodeRefusalReason(reason)
		require.NoError(t, err, "refusal reason %s has no wire value", reason)
	}

	// Each pair names one reason on both sides: a swap of two wire values
	// would leave every count above intact and say the wrong reason.
	for _, pair := range notYetReasons {
		require.Equal(t, "NOT_YET_REASON_"+strings.ToUpper(pair.product.String()), pair.wire.String())
	}

	for _, pair := range refusalReasons {
		require.Equal(t, "REFUSAL_REASON_"+strings.ToUpper(pair.product.String()), pair.wire.String())
	}

	seenNotYet := make(map[relayv1.NotYetReason]int)
	for _, pair := range notYetReasons {
		seenNotYet[pair.wire]++
	}

	for value := range relayv1.NotYetReason_name {
		wire := relayv1.NotYetReason(value)
		if wire == relayv1.NotYetReason_NOT_YET_REASON_UNSPECIFIED {
			require.Zero(t, seenNotYet[wire], "the unspecified reason is mapped")

			continue
		}

		require.Equal(t, 1, seenNotYet[wire], "wire reason %s must be mapped exactly once", wire)
	}

	seenRefusal := make(map[relayv1.RefusalReason]int)
	for _, pair := range refusalReasons {
		seenRefusal[pair.wire]++
	}

	for value := range relayv1.RefusalReason_name {
		wire := relayv1.RefusalReason(value)
		if wire == relayv1.RefusalReason_REFUSAL_REASON_UNSPECIFIED {
			require.Zero(t, seenRefusal[wire], "the unspecified reason is mapped")

			continue
		}

		require.Equal(t, 1, seenRefusal[wire], "wire reason %s must be mapped exactly once", wire)
	}
}

// One case per subject kind and per outcome: the encoded frame passes the
// contract's own validation and names exactly the subject and the outcome
// the answer carries.
func TestAnAnswerEncodesSubjectAndOutcome(t *testing.T) {
	t.Parallel()

	vaultID, accountID := uuid.New(), uuid.New()
	attemptID, intentID := uuid.New(), uuid.New()

	subjects := map[pairing.AnswerSubjectKind]func() (pairing.AnswerSubject, error){
		pairing.AnswerSubjectKindVaultVersion: func() (pairing.AnswerSubject, error) {
			return pairing.VaultVersionSubject(ids.VaultID(vaultID), encodedHash)
		},
		pairing.AnswerSubjectKindAttempt: func() (pairing.AnswerSubject, error) {
			return pairing.AttemptSubject(ids.AccountID(accountID), ids.AttemptID(attemptID))
		},
		pairing.AnswerSubjectKindCertificate: func() (pairing.AnswerSubject, error) {
			return pairing.CertificateSubject(ids.AccountID(accountID), 0, encodedHash)
		},
		pairing.AnswerSubjectKindIntent: func() (pairing.AnswerSubject, error) {
			return pairing.IntentSubject(ids.AccountID(accountID), ids.IntentID(intentID))
		},
		pairing.AnswerSubjectKindAccount: func() (pairing.AnswerSubject, error) {
			return pairing.AccountSubject(ids.AccountID(accountID))
		},
	}
	require.Len(t, subjects, len(pairing.AnswerSubjectKindValues()), "a subject kind has no case")

	for kind, build := range subjects {
		subject, err := build()
		require.NoError(t, err)

		answer, err := pairing.NewAnswer(subject, pairing.NotYet(pairing.NotYetReasonWindowLimit))
		notYet := encodedAnswer(t, answer, err)
		require.Equal(t, relayv1.NotYetReason_NOT_YET_REASON_WINDOW_LIMIT, notYet.GetNotYet().GetReason(), kind)

		answer, err = pairing.NewAnswer(subject, pairing.Refused(pairing.RefusalReasonCheckFailed))
		refused := encodedAnswer(t, answer, err)
		require.Equal(t, relayv1.RefusalReason_REFUSAL_REASON_CHECK_FAILED, refused.GetRefused().GetReason(), kind)

		requireSubject(t, refused, subject)
	}

	certificate, err := subjects[pairing.AnswerSubjectKindCertificate]()
	require.NoError(t, err)

	statement := bytes.Repeat([]byte{0x5c}, pairing.StoredCanonicalBytes)
	storedAnswer, err := pairing.NewStoredAnswer(certificate, pairing.SignedArtifact{
		Canonical: statement, IdentitySignature: signature(3),
	})
	stored := encodedAnswer(t, storedAnswer, err)
	require.Equal(t, statement, stored.GetStored().GetCanonical())
	require.Equal(t, signature(3), stored.GetStored().GetIdentitySignature())
	requireSubject(t, stored, certificate)

	// An answer the contract would refuse never reaches the wire, however it
	// was put together.
	_, err = encodeSignerFrame(pairing.SignerFrame{
		Kind:   pairing.SignerFrameAnswer,
		Answer: &pairing.Answer{Subject: certificate, Verdict: pairing.Refused("busy")},
	}, testBackends())
	require.ErrorIs(t, err, pairing.ErrUnmappableFrame)
}

func encodedAnswer(t *testing.T, answer *pairing.Answer, err error) *relayv1.SignerAnswer {
	t.Helper()

	require.NoError(t, err)

	frame, err := encodeSignerFrame(
		pairing.SignerFrame{Kind: pairing.SignerFrameAnswer, Answer: answer},
		testBackends(),
	)
	require.NoError(t, err)
	require.NoError(t, protovalidate.Validate(frame))

	return frame.GetAnswer()
}

func requireSubject(t *testing.T, wire *relayv1.SignerAnswer, subject pairing.AnswerSubject) {
	t.Helper()

	account := subject.AccountID.UUID()

	switch subject.Kind {
	case pairing.AnswerSubjectKindVaultVersion:
		vault := subject.VaultID.UUID()
		require.Equal(t, vault[:], wire.GetVaultVersion().GetVaultId())
		require.Equal(t, []byte(subject.VaultHash), wire.GetVaultVersion().GetVaultHash())
	case pairing.AnswerSubjectKindAttempt:
		attempt := subject.AttemptID.UUID()
		require.Equal(t, account[:], wire.GetAttempt().GetAccountId())
		require.Equal(t, attempt[:], wire.GetAttempt().GetAttemptId())
	case pairing.AnswerSubjectKindCertificate:
		require.Equal(t, account[:], wire.GetCertificate().GetAccountId())
		require.True(t, wire.GetCertificate().HasKeyEpoch(), "key epoch zero was dropped")
		require.Equal(t, subject.KeyEpoch, wire.GetCertificate().GetKeyEpoch())
		require.Equal(t, []byte(subject.CertificateHash), wire.GetCertificate().GetCertificateHash())
	case pairing.AnswerSubjectKindIntent:
		intent := subject.IntentID.UUID()
		require.Equal(t, account[:], wire.GetIntent().GetAccountId())
		require.Equal(t, intent[:], wire.GetIntent().GetIntentId())
	case pairing.AnswerSubjectKindAccount:
		require.Equal(t, account[:], wire.GetAccount().GetAccountId())
	default:
		t.Fatalf("subject kind %q has no wire arm", subject.Kind)
	}
}
