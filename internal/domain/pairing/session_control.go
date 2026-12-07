package pairing

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strconv"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// unknownName is what every closed vocabulary here renders a value outside it
// as. It is one constant because the alternative -- the same literal in four
// String methods -- is four places to get a rename wrong.
const unknownName = "unknown"

// ControlClass names one Hub control announcement. The set is closed by the V1
// contract; there is no "other" class, because a frame this signer cannot
// classify is an unknown required frame and closes the session.
//
//lint:wire-enum discriminator of the protobuf control oneof: the cases are the contract, zero is not a class
type ControlClass uint8

// The seven announcement classes of the control plane. Each names the wire
// case it decodes, so a reader holding a frame and a class never has to
// translate between two vocabularies for one announcement.
const (
	ControlVaultInvitation ControlClass = iota + 1
	ControlAccountManifest
	ControlActivationRequest
	ControlAccountCertificate
	ControlTransactionDecision
	ControlSigningAttempt
	ControlAccountClosed
)

// String names the class for the semantic key and for logs.
func (c ControlClass) String() string {
	switch c {
	case ControlVaultInvitation:
		return "vault_invitation"
	case ControlAccountManifest:
		return "account_manifest"
	case ControlActivationRequest:
		return "activation_request"
	case ControlAccountCertificate:
		return "account_certificate"
	case ControlTransactionDecision:
		return "transaction_decision"
	case ControlSigningAttempt:
		return "signing_attempt"
	case ControlAccountClosed:
		return "account_closed"
	default:
		return unknownName
	}
}

// ControlClasses lists every declared class, so a completeness test can
// enumerate the set instead of restating it.
func ControlClasses() []ControlClass {
	return []ControlClass{
		ControlVaultInvitation,
		ControlAccountManifest,
		ControlActivationRequest,
		ControlAccountCertificate,
		ControlTransactionDecision,
		ControlSigningAttempt,
		ControlAccountClosed,
	}
}

// Control is one Hub control announcement, flattened across the seven
// classes. It is one struct rather than seven because every field below is
// either an exact artifact the announcement carries or a correlation value the
// contract puts beside it, and the dispatch that queues them must read the
// correlation values without knowing which class it holds. The business
// reaction to each class belongs to workers/announcementresponder, not here.
type Control struct {
	Class ControlClass
	// Canonical is the exact canonical artifact this announcement carries:
	// the vault manifest, the account manifest, the activation challenge, the
	// certificate, or the transaction intent. The account closure is the one
	// class without an artifact: its statement IS the frame, and the manifest
	// hash it binds the closure to travels as its own field below.
	Canonical []byte
	// Acceptances are the certificate's own acceptance artifacts. They are
	// absent for a draft and complete for final activation.
	Acceptances []SignedArtifact
	// QuorumSignerIDs is the minimal quorum an activation or signing attempt
	// names, in the Hub's order.
	QuorumSignerIDs []ids.SignerID
	AccountID       ids.AccountID
	AttemptID       ids.AttemptID
	KeyEpoch        uint64
	StartsAtUnixMs  int64
	DeadlineUnixMs  int64
	// AccountManifestHash is the closure's own binding: the manifest hash the
	// Hub closes the account under, as the string the Hub compares. It is a
	// field rather than an artifact reference because the closure carries no
	// artifact for it to live in.
	AccountManifestHash string
	// Reason is the Hub's word for why the account is closed, verbatim: the
	// local failure code it becomes is the Hub's string, not a translation.
	Reason string
}

// ControlKey is the semantic identity of one control announcement. Two frames
// with the same key describe the same due control, so a queue holding one of
// them may coalesce the other into it.
type ControlKey string

// IdentityDigest is the digest of WHICH DUE CONTROL this announcement is: the
// class, the artifact bytes, the acceptances, the quorum, and the correlation
// axes -- account, attempt and key epoch -- plus, for a closure, the manifest
// hash it binds the statement to. The Hub-controlled closure reason is not an
// identity axis: varying free text must not manufacture parallel due controls.
//
// It deliberately EXCLUDES the two timing fields, and that exclusion is a
// safety property rather than a simplification. The Hub restamps starts_at on
// every reconciliation pass and may extend a deadline as an attempt makes
// progress, so a digest covering them would turn the Hub's ordinary
// re-announcement of a control this signer is still working into a
// contradiction -- answered, under the rule for conflicting bytes, with an
// attempt-terminal STALE_ATTEMPT. The Hub would kill its own live ceremony,
// on its own reconciliation tick.
//
// What remains is exactly the question the bounded lane has to decide: are
// these two frames the same due control? Timing is how long it has, not which
// one it is. Drift in anything this digest covers is still a contradiction and
// still fails closed.
func (c Control) IdentityDigest() [sha256.Size]byte {
	sum := sha256.New()

	write := func(parts ...[]byte) {
		for _, part := range parts {
			// The length prefix is what stops two different field splits from
			// hashing alike: without it {"ab",""} and {"a","b"} agree.
			var size [8]byte
			binary.BigEndian.PutUint64(size[:], uint64(len(part)))
			_, _ = sum.Write(size[:])
			_, _ = sum.Write(part)
		}
	}

	var scalars [8]byte

	binary.BigEndian.PutUint64(scalars[:], uint64(c.Class))
	_, _ = sum.Write(scalars[:])

	write(c.Canonical)

	// Each list is counted before it is written, and the count is a second
	// boundary the per-field prefixes do not supply: one acceptance writes two
	// fields and two quorum members write two more, so without the counts a
	// certificate carrying one acceptance and an activation request naming two
	// signers write the same fields in the same order and hash alike.
	binary.BigEndian.PutUint64(scalars[:], uint64(len(c.Acceptances)))
	_, _ = sum.Write(scalars[:])

	for _, acceptance := range c.Acceptances {
		write(acceptance.Canonical, acceptance.IdentitySignature)
	}

	binary.BigEndian.PutUint64(scalars[:], uint64(len(c.QuorumSignerIDs)))
	_, _ = sum.Write(scalars[:])

	for _, member := range c.QuorumSignerIDs {
		id := member.UUID()
		write(id[:])
	}

	account, attempt := c.AccountID.UUID(), c.AttemptID.UUID()
	write(account[:], attempt[:])

	binary.BigEndian.PutUint64(scalars[:], c.KeyEpoch)
	_, _ = sum.Write(scalars[:])

	// The closure's manifest binding closes the digest. Without it two closures
	// of one account would coalesce into one queue slot, and a second closure
	// naming a different manifest hash -- one this signer must answer with
	// ACCOUNT_STATE_INVALID -- could never be told apart from the first.
	write([]byte(c.AccountManifestHash))

	return [sha256.Size]byte(sum.Sum(nil))
}

// Key returns the semantic identity this announcement coalesces on.
//
// An attempt-bearing announcement is identified by its Hub-minted attempt: the
// Hub mints one per attempt and never reuses it, so no two distinct due
// controls can collide. An announcement without an attempt carries no
// identifier of its own on the wire at all -- VaultInvitation is nothing but
// the manifest bytes -- so its identity is the digest of everything it
// carries.
//
// That digest covers the acceptances as well as the artifact, and the
// certificate is why: the two-round certificate flow sends the same canonical
// bytes twice, first as a draft with no acceptances and then complete with all
// of them. Keying on the artifact alone would
// coalesce the second round into the first and lose the activation.
//
// The class is part of the key rather than assumed distinct by the identifier:
// an activation request and a signing attempt could in principle be minted
// with the same attempt bytes by a Hub this signer does not trust, and two
// unrelated controls sharing one queue slot is exactly the confusion the
// bounded queue must not have.
func (c Control) Key() ControlKey {
	prefix := c.Class.String() + ":"

	if !c.AttemptID.IsZero() {
		return ControlKey(prefix + "attempt:" + c.AttemptID.String())
	}

	digest := c.IdentityDigest()

	return ControlKey(prefix + "artifact:" + hex.EncodeToString(digest[:]))
}

// String renders the announcement without its artifact bytes. A control frame
// carries signed artifacts and, for a certificate, a whole roster's acceptances;
// a log line reproduces the identifiers and the shape, never the payload.
func (c Control) String() string {
	return "control{class=" + c.Class.String() +
		" account=" + c.AccountID.String() +
		" attempt=" + c.AttemptID.String() +
		" epoch=" + strconv.FormatUint(c.KeyEpoch, 10) +
		" canonical_bytes=" + strconv.Itoa(len(c.Canonical)) +
		" acceptances=" + strconv.Itoa(len(c.Acceptances)) + "}"
}

// GoString redacts %#v the same way String redacts %v. Control is not a
// fmt.Formatter, unlike Envelope: what it carries is a signed canonical
// artifact rather than ciphertext or key material, so the redaction here is
// for log compactness and correlation, not for the secret boundary.
func (c Control) GoString() string { return c.String() }

// Deadline reports the deadline the runtime currently holds for the control
// of one ATTEMPT, and whether it holds such a control at all.
//
// It is a function rather than a value because the value moves: the Hub
// restamps timing on every reconciliation pass and extends a deadline as an
// attempt makes progress, and a coalesced re-announcement updates what the
// lane holds while a strand is already inside the reaction. A handler given a
// copy taken at dispatch would expire an attempt under a deadline the Hub had
// already replaced.
//
// It takes an attempt identifier rather than closing over one because the
// question is asked about TWO attempts, not one: a handler asks about its own,
// and the lazy expiry that replaces a stuck attempt asks about the SIBLING it
// is about to expire — which is live in another strand, under a deadline that
// exists only here until that strand commits something.
type Deadline func(attemptID ids.AttemptID) (int64, bool)

// HeldFor is what the runtime currently announces for one attempt, and zero
// when it announces nothing — a runtime that holds no deadline for it, and a
// caller with no runtime to ask at all, are the same answer here.
//
// It is only the ANNOUNCED term: the rule that combines it with the row and
// the parent window is the domain's (account.Attempt.EffectiveDeadline), so a
// caller cannot get the combination wrong on its own.
func (d Deadline) HeldFor(attemptID ids.AttemptID) int64 {
	if d == nil {
		return 0
	}

	held, ok := d(attemptID)
	if !ok {
		return 0
	}

	return held
}
