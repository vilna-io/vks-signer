package hubclient

import (
	"buf.build/go/protovalidate"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// notYetReasons and refusalReasons pair each product reason with its wire
// value, as codes does for stream errors. Both sets are closed on the wire: a
// reason missing here is a frame the encoder refuses, never one sent with an
// unspecified reason the hub would refuse in turn.
//
//nolint:gochecknoglobals // an immutable translation table between two closed enums.
var notYetReasons = []struct {
	product pairing.NotYetReason
	wire    relayv1.NotYetReason
}{
	{pairing.NotYetReasonVaultVersionBehind, relayv1.NotYetReason_NOT_YET_REASON_VAULT_VERSION_BEHIND},
	{pairing.NotYetReasonAccountStateBehind, relayv1.NotYetReason_NOT_YET_REASON_ACCOUNT_STATE_BEHIND},
	{pairing.NotYetReasonWindowLimit, relayv1.NotYetReason_NOT_YET_REASON_WINDOW_LIMIT},
	{pairing.NotYetReasonVersionUndecided, relayv1.NotYetReason_NOT_YET_REASON_VERSION_UNDECIDED},
}

//nolint:gochecknoglobals // an immutable translation table between two closed enums.
var refusalReasons = []struct {
	product pairing.RefusalReason
	wire    relayv1.RefusalReason
}{
	{pairing.RefusalReasonNotParticipant, relayv1.RefusalReason_REFUSAL_REASON_NOT_PARTICIPANT},
	{pairing.RefusalReasonNoShare, relayv1.RefusalReason_REFUSAL_REASON_NO_SHARE},
	{pairing.RefusalReasonAccountLimit, relayv1.RefusalReason_REFUSAL_REASON_ACCOUNT_LIMIT},
	{pairing.RefusalReasonCheckFailed, relayv1.RefusalReason_REFUSAL_REASON_CHECK_FAILED},
	{pairing.RefusalReasonVersionLeft, relayv1.RefusalReason_REFUSAL_REASON_VERSION_LEFT},
	{pairing.RefusalReasonAttemptFailed, relayv1.RefusalReason_REFUSAL_REASON_ATTEMPT_FAILED},
}

// encodeAnswerFrame renders one node answer. The answer is validated again
// here, and the frame is validated against the schema before it leaves: an
// answer the hub would refuse is this node's defect and is refused at home.
func encodeAnswerFrame(answer *pairing.Answer) (*relayv1.SignerFrame, error) {
	err := answer.Validate()
	if err != nil {
		return nil, unmappable("answer frame: %s", err)
	}

	wire := &relayv1.SignerAnswer{}

	encodeAnswerSubject(wire, answer.Subject)

	err = encodeAnswerOutcome(wire, answer)
	if err != nil {
		return nil, err
	}

	if protovalidate.Validate(wire) != nil {
		return nil, unmappable("answer frame breaks the relay contract")
	}

	frame := &relayv1.SignerFrame{}
	frame.SetAnswer(wire)

	return frame, nil
}

// encodeAnswerSubject writes the fields of the subject's own kind and no
// other. Validate has already refused a kind the contract does not name.
func encodeAnswerSubject(wire *relayv1.SignerAnswer, subject pairing.AnswerSubject) {
	switch subject.Kind {
	case pairing.AnswerSubjectKindVaultVersion:
		wire.SetVaultVersion(relayv1.AnswerVaultVersion_builder{
			VaultId:   encodeUUID(subject.VaultID.UUID()),
			VaultHash: []byte(subject.VaultHash),
		}.Build())
	case pairing.AnswerSubjectKindAttempt:
		wire.SetAttempt(relayv1.AnswerAttempt_builder{
			AccountId: encodeUUID(subject.AccountID.UUID()),
			AttemptId: encodeUUID(subject.AttemptID.UUID()),
		}.Build())
	case pairing.AnswerSubjectKindCertificate:
		wire.SetCertificate(relayv1.AnswerCertificate_builder{
			AccountId:       encodeUUID(subject.AccountID.UUID()),
			KeyEpoch:        new(subject.KeyEpoch),
			CertificateHash: []byte(subject.CertificateHash),
		}.Build())
	case pairing.AnswerSubjectKindIntent:
		wire.SetIntent(relayv1.AnswerIntent_builder{
			AccountId: encodeUUID(subject.AccountID.UUID()),
			IntentId:  encodeUUID(subject.IntentID.UUID()),
		}.Build())
	case pairing.AnswerSubjectKindAccount:
		wire.SetAccount(relayv1.AnswerAccount_builder{
			AccountId: encodeUUID(subject.AccountID.UUID()),
		}.Build())
	default:
		// Refused by Validate; the schema check after it refuses an answer
		// with no subject arm as well.
	}
}

func encodeAnswerOutcome(wire *relayv1.SignerAnswer, answer *pairing.Answer) error {
	switch {
	case answer.Stored != nil:
		wire.SetStored(relayv1.CertificateStored_builder{
			Canonical:         answer.Stored.Canonical,
			IdentitySignature: answer.Stored.IdentitySignature,
		}.Build())
	case answer.Verdict.NotYet != "":
		reason, err := encodeNotYetReason(answer.Verdict.NotYet)
		if err != nil {
			return err
		}

		wire.SetNotYet(relayv1.NotYet_builder{Reason: reason.Enum()}.Build())
	default:
		reason, err := encodeRefusalReason(answer.Verdict.Refused)
		if err != nil {
			return err
		}

		wire.SetRefused(relayv1.Refused_builder{Reason: reason.Enum()}.Build())
	}

	return nil
}

func encodeNotYetReason(reason pairing.NotYetReason) (relayv1.NotYetReason, error) {
	for _, pair := range notYetReasons {
		if pair.product == reason {
			return pair.wire, nil
		}
	}

	return relayv1.NotYetReason_NOT_YET_REASON_UNSPECIFIED, unmappable("not-yet reason %q has no wire value", reason)
}

func encodeRefusalReason(reason pairing.RefusalReason) (relayv1.RefusalReason, error) {
	for _, pair := range refusalReasons {
		if pair.product == reason {
			return pair.wire, nil
		}
	}

	return relayv1.RefusalReason_REFUSAL_REASON_UNSPECIFIED, unmappable("refusal reason %q has no wire value", reason)
}
