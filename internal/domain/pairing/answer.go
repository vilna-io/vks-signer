package pairing

import (
	"crypto/sha256"
	"errors"
	"strings"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// ErrInvalidAnswer reports an answer, a subject or a verdict that the relay
// contract would refuse: a subject missing a field its kind needs, a verdict
// with no reason or with two, or a stored statement about anything but a
// certificate. It names a defect of this node, never a peer's input.
var ErrInvalidAnswer = errors.New("the node answer is not one the relay contract carries")

// AnswerSubject names the work one answer is about, as the hub delivered it.
// Kind says which of the fields below are the subject; the others stay zero.
//
//   - vault_version: VaultID and VaultHash.
//   - attempt: AccountID and AttemptID.
//   - certificate: AccountID, KeyEpoch and CertificateHash.
//   - intent: AccountID and IntentID.
//   - account: AccountID.
//
// Build one with the constructor of its kind, which refuses a missing field.
type AnswerSubject struct {
	Kind            AnswerSubjectKind
	VaultID         ids.VaultID
	VaultHash       string
	AccountID       ids.AccountID
	AttemptID       ids.AttemptID
	KeyEpoch        uint64
	CertificateHash string
	IntentID        ids.IntentID
}

// VaultVersionSubject names a vault version: the subject of an invitation, a
// revision notice or a lineage.
func VaultVersionSubject(vaultID ids.VaultID, vaultHash string) (AnswerSubject, error) {
	//nolint:exhaustruct_v5 // a tagged union: the kind names the fields that are set.
	return AnswerSubject{Kind: AnswerSubjectKindVaultVersion, VaultID: vaultID, VaultHash: vaultHash}.checked()
}

// AttemptSubject names a session of an account: a key generation, a change of
// access, a self-test or a signing attempt, and a relay envelope of one.
func AttemptSubject(accountID ids.AccountID, attemptID ids.AttemptID) (AnswerSubject, error) {
	//nolint:exhaustruct_v5 // a tagged union: the kind names the fields that are set.
	return AnswerSubject{Kind: AnswerSubjectKindAttempt, AccountID: accountID, AttemptID: attemptID}.checked()
}

// CertificateSubject names a certificate of an account, draft or final. Key
// epoch zero is a real key epoch, the one of every key generation.
func CertificateSubject(accountID ids.AccountID, keyEpoch uint64, certificateHash string) (AnswerSubject, error) {
	//nolint:exhaustruct_v5 // a tagged union: the kind names the fields that are set.
	return AnswerSubject{
		Kind: AnswerSubjectKindCertificate, AccountID: accountID, KeyEpoch: keyEpoch, CertificateHash: certificateHash,
	}.checked()
}

// IntentSubject names a transaction intent the hub asked a decision on.
func IntentSubject(accountID ids.AccountID, intentID ids.IntentID) (AnswerSubject, error) {
	//nolint:exhaustruct_v5 // a tagged union: the kind names the fields that are set.
	return AnswerSubject{Kind: AnswerSubjectKindIntent, AccountID: accountID, IntentID: intentID}.checked()
}

// AccountSubject names an account, for an AccountClosed.
func AccountSubject(accountID ids.AccountID) (AnswerSubject, error) {
	//nolint:exhaustruct_v5 // a tagged union: the kind names the fields that are set.
	return AnswerSubject{Kind: AnswerSubjectKindAccount, AccountID: accountID}.checked()
}

// Validate refuses a subject whose kind is not declared, or that misses a
// field its kind needs. A field another kind uses is not looked at here: the
// encoder writes only the fields of the subject's own kind.
func (s AnswerSubject) Validate() error {
	complete, declared := subjectComplete[s.Kind]
	if !declared {
		return werr.Wrapf(ErrInvalidAnswer, "subject kind %q is not one the contract names", s.Kind)
	}

	if !complete(s) {
		return werr.Wrapf(ErrInvalidAnswer, "the %s subject misses a field its kind needs", s.Kind)
	}

	return nil
}

func (s AnswerSubject) checked() (AnswerSubject, error) {
	err := s.Validate()
	if err != nil {
		return AnswerSubject{}, err
	}

	return s, nil
}

// subjectComplete holds, for each kind, whether a subject carries every field
// that kind needs.
//
//nolint:gochecknoglobals // an immutable table over a closed set.
var subjectComplete = map[AnswerSubjectKind]func(AnswerSubject) bool{
	AnswerSubjectKindVaultVersion: func(s AnswerSubject) bool { return !s.VaultID.IsZero() && canonicalHash(s.VaultHash) },
	AnswerSubjectKindAttempt:      func(s AnswerSubject) bool { return !s.AccountID.IsZero() && !s.AttemptID.IsZero() },
	AnswerSubjectKindCertificate: func(s AnswerSubject) bool {
		return !s.AccountID.IsZero() && canonicalHash(s.CertificateHash)
	},
	AnswerSubjectKindIntent:  func(s AnswerSubject) bool { return !s.AccountID.IsZero() && !s.IntentID.IsZero() },
	AnswerSubjectKindAccount: func(s AnswerSubject) bool { return !s.AccountID.IsZero() },
}

// canonicalHash reports whether value has the shape of every hash the relay
// contract names: "sha256:" and sha256.Size lowercase hex bytes.
func canonicalHash(value string) bool {
	digest, ok := strings.CutPrefix(value, "sha256:")
	if !ok || len(digest) != sha256.Size*2 {
		return false
	}

	for _, character := range digest {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}

	return true
}

// Verdict is "not yet" or "refused", each with its reason. Exactly one of the
// two is set.
type Verdict struct {
	NotYet  NotYetReason
	Refused RefusalReason
}

// NotYet is the verdict of a subject this node expects to take later.
func NotYet(reason NotYetReason) Verdict { return Verdict{NotYet: reason, Refused: ""} }

// Refused is the verdict of a subject this node will not take.
func Refused(reason RefusalReason) Verdict { return Verdict{NotYet: "", Refused: reason} }

// Validate refuses a verdict with no reason, with both, or with a reason the
// contract does not define.
func (v Verdict) Validate() error {
	switch {
	case v.NotYet != "" && v.Refused != "":
		return werr.Wrapf(ErrInvalidAnswer, "a verdict is not yet or refused, never both")
	case v.NotYet != "":
		if !v.NotYet.IsValid() {
			return werr.Wrapf(ErrInvalidAnswer, "not-yet reason %q is not one the contract names", v.NotYet)
		}

		return nil
	case v.Refused != "":
		if !v.Refused.IsValid() {
			return werr.Wrapf(ErrInvalidAnswer, "refusal reason %q is not one the contract names", v.Refused)
		}

		return nil
	default:
		return werr.Wrapf(ErrInvalidAnswer, "a verdict carries no reason")
	}
}

// String names the verdict for logs.
func (v Verdict) String() string {
	if v.NotYet != "" {
		return "not_yet:" + v.NotYet.String()
	}

	return "refused:" + v.Refused.String()
}

// Answer is this node's answer to work the hub delivered: the subject it is
// about and either a verdict or, for a final certificate, the node's signed
// statement that it stored it. Exactly one of Verdict and Stored is set.
//
// "Not yet" and "refused" are unsigned: they are the node's word about itself
// on its own authenticated stream, and they change only the pace at which the
// hub delivers the subject to this node.
type Answer struct {
	Subject AnswerSubject
	Verdict Verdict
	Stored  *SignedArtifact
	// FromBytesAlone marks a verdict that is a function of the frame's bytes
	// alone: a repeat of the same bytes earns it again, whatever this node
	// holds. It never travels on the wire; it tells the session that it may
	// answer a repeat from memory.
	FromBytesAlone bool
}

// NewAnswer builds the verdict answer about one subject.
func NewAnswer(subject AnswerSubject, verdict Verdict) (*Answer, error) {
	answer := &Answer{Subject: subject, Verdict: verdict, Stored: nil, FromBytesAlone: false}

	err := answer.Validate()
	if err != nil {
		return nil, err
	}

	return answer, nil
}

// The sizes of the one stored statement there is, the core's
// CertificateStored: its canonical form is six fixed-size fields, and the
// identity signature over it is an Ed25519 signature. The relay contract
// bounds both, and so does the node's row of the statement.
const (
	StoredCanonicalBytes = 134
	StoredSignatureBytes = 64
)

// NewStoredAnswer builds the answer that carries this node's signed statement
// that it verified and stored the final certificate the subject names. A
// statement of another size than StoredCanonicalBytes and
// StoredSignatureBytes is refused.
func NewStoredAnswer(subject AnswerSubject, stored SignedArtifact) (*Answer, error) {
	answer := &Answer{
		Subject:        subject,
		Verdict:        Verdict{NotYet: "", Refused: ""},
		Stored:         &stored,
		FromBytesAlone: false,
	}

	err := answer.Validate()
	if err != nil {
		return nil, err
	}

	return answer, nil
}

// Validate refuses an answer the relay contract would refuse.
func (a *Answer) Validate() error {
	if a == nil {
		return werr.Wrapf(ErrInvalidAnswer, "no answer")
	}

	err := a.Subject.Validate()
	if err != nil {
		return err
	}

	if a.Stored == nil {
		return a.Verdict.Validate()
	}

	switch {
	case a.Verdict != (Verdict{NotYet: "", Refused: ""}):
		return werr.Wrapf(ErrInvalidAnswer, "an answer carries a verdict or a stored statement, never both")
	case a.Subject.Kind != AnswerSubjectKindCertificate:
		return werr.Wrapf(ErrInvalidAnswer, "a stored statement answers a certificate, not a %s", a.Subject.Kind)
	case len(a.Stored.Canonical) != StoredCanonicalBytes || len(a.Stored.IdentitySignature) != StoredSignatureBytes:
		return werr.Wrapf(ErrInvalidAnswer,
			"a stored statement is %d canonical bytes and a %d-byte signature", StoredCanonicalBytes,
			StoredSignatureBytes)
	default:
		return nil
	}
}
