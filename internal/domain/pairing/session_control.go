package pairing

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"strconv"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// unknownClass is how an announcement that carries no class renders.
const unknownClass = "unknown"

// Control is one Hub control announcement, flattened across its classes. It
// is one struct rather than one per class because every field below is either
// an exact artifact the announcement carries or a correlation value the
// contract puts beside it, and the dispatch that queues them must read the
// correlation values without knowing which class it holds. The three vault
// revision classes carry more structure than one artifact -- versions, each
// with its decisions -- so each has an arm of its own below, set only for its
// class. The business reaction to each class belongs to
// workers/announcementresponder, not here.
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
	// BaseKeyEpoch is, for an account manifest of a transfer, the key epoch
	// of the base the Hub starts the transfer from. It is zero for every
	// other announcement. It never makes the signer act: it can only refuse
	// a manifest whose base is not the one the signer holds.
	BaseKeyEpoch uint64
	// SpentEpochProofs are, for an account manifest of a transfer, the
	// signed certificate acceptances of the account the Hub lists as proof
	// that key epochs were spent, exactly as they travelled. They are empty
	// for every other announcement. Nothing here is evidence until the
	// transfers have verified each one against the node's own record of the
	// version the manifest names.
	SpentEpochProofs []SignedArtifact
	StartsAtUnixMs   int64
	DeadlineUnixMs   int64
	// AccountManifestHash is the closure's own binding: the manifest hash the
	// Hub closes the account under, as the string the Hub compares. It is a
	// field rather than an artifact reference because the closure carries no
	// artifact for it to live in.
	AccountManifestHash string
	// Reason is the Hub's word for why the account is closed, verbatim: the
	// local failure code it becomes is the Hub's string, not a translation.
	Reason string
	// Notice, Lineage and OwnDecisions are the vault revision classes' own
	// content. At most one is set, and only for its own class; every other
	// class carries none.
	Notice       *VaultNotice
	Lineage      *VaultLineageFrame
	OwnDecisions *OwnDecisionsFrame
}

// SignedVaultDecision is one signed vault decision -- an acceptance or a
// rejection of one version -- with the identity public key of the signer
// that made it. The key is the Hub's claim: a receiver checks it against the
// identity fingerprint the decided version records for that signer before it
// verifies the signature.
type SignedVaultDecision struct {
	Acceptance        SignedArtifact
	IdentityPublicKey []byte
}

// VaultVersionFrame is one vault version as the relay carries it: the exact
// canonical manifest and its participants' signed decisions, in the order
// they travelled.
type VaultVersionFrame struct {
	ManifestCanonical []byte
	Acceptances       []SignedVaultDecision
}

// VaultNotice is the Hub's statement of where a proposed vault version
// stands: the version's exact canonical manifest, the outcome the Hub names
// and the signed decisions it puts beside that outcome. None of it is
// evidence until the receiver has verified the decisions itself.
type VaultNotice struct {
	ManifestCanonical []byte
	Outcome           NoticeOutcome
	Decisions         []SignedVaultDecision
}

// VaultLineageFrame is every version of one vault, the first version first,
// as the Hub sends it. The receiver verifies the whole chain itself.
type VaultLineageFrame struct {
	VaultID  ids.VaultID
	Versions []VaultVersionFrame
}

// OwnDecisionsFrame is the Hub returning to this signer the vault decisions
// it holds as this signer's own for one vault. The list may be incomplete,
// and a receiver ignores every decision it cannot verify as its own.
type OwnDecisionsFrame struct {
	VaultID   ids.VaultID
	Decisions []SignedArtifact
}

// ControlKey is the semantic identity of one control announcement. Two frames
// with the same key describe the same due control, so a queue holding one of
// them may coalesce the other into it.
type ControlKey string

// IdentityDigest is the digest of WHICH DUE CONTROL this announcement is: the
// class, the artifact bytes, the acceptances, the proofs of a spent key epoch,
// the quorum, and the correlation axes -- account, attempt, key epoch and the
// base key epoch a transfer's manifest names -- plus, for a closure, the manifest
// hash it binds the statement to, and for a vault revision class the whole of
// its arm: a notice's manifest, outcome and decisions, a lineage's vault and
// every version with its decisions, an own-decision list's vault and every
// decision. The Hub-controlled closure reason is not an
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
	sum := digestWriter{Hash: sha256.New()}

	sum.fields([]byte(c.Class), c.Canonical)

	// Each list is counted before it is written, and the count is a second
	// boundary the per-field prefixes do not supply: one acceptance writes two
	// fields and two quorum members write two more, so without the counts a
	// certificate carrying one acceptance and an activation request naming two
	// signers write the same fields in the same order and hash alike.
	sum.count(len(c.Acceptances))

	for _, acceptance := range c.Acceptances {
		sum.fields(acceptance.Canonical, acceptance.IdentitySignature)
	}

	// The proofs are a fact of the try a manifest announces: the Hub fixes
	// them per try, so an honest repeat coalesces, and a frame that changes
	// them under a queued attempt is a contradiction rather than a repeat.
	sum.count(len(c.SpentEpochProofs))

	for _, proof := range c.SpentEpochProofs {
		sum.fields(proof.Canonical, proof.IdentitySignature)
	}

	sum.count(len(c.QuorumSignerIDs))

	for _, member := range c.QuorumSignerIDs {
		id := member.UUID()
		sum.fields(id[:])
	}

	account, attempt := c.AccountID.UUID(), c.AttemptID.UUID()
	sum.fields(account[:], attempt[:])
	sum.scalar(c.KeyEpoch)
	sum.scalar(c.BaseKeyEpoch)

	// The closure's manifest binding follows. Without it two closures
	// of one account would coalesce into one queue slot, and a second closure
	// naming a different manifest hash -- one this signer must answer with
	// ACCOUNT_STATE_INVALID -- could never be told apart from the first.
	sum.fields([]byte(c.AccountManifestHash))

	c.digestVaultArms(sum)

	return [sha256.Size]byte(sum.Sum(nil))
}

// digestWriter writes the identity digest's two kinds of token: a field, as
// its length and then its bytes, and a fixed eight-byte number.
type digestWriter struct{ hash.Hash }

// fields writes each part behind its length. The length prefix is what stops
// two different field splits from hashing alike: without it {"ab",""} and
// {"a","b"} agree.
func (w digestWriter) fields(parts ...[]byte) {
	for _, part := range parts {
		w.count(len(part))
		_, _ = w.Write(part)
	}
}

func (w digestWriter) scalar(value uint64) {
	var word [8]byte
	binary.BigEndian.PutUint64(word[:], value)
	_, _ = w.Write(word[:])
}

func (w digestWriter) count(n int) { w.scalar(uint64(n)) }

// presence is the word that says whether an arm is set.
func presence[T any](arm *T) int {
	if arm == nil {
		return 0
	}

	return 1
}

// decisions writes a counted list of signed vault decisions, each as its
// artifact, its signature and the key beside them.
func (w digestWriter) decisions(list []SignedVaultDecision) {
	w.count(len(list))

	for _, decision := range list {
		w.fields(decision.Acceptance.Canonical, decision.Acceptance.IdentitySignature, decision.IdentityPublicKey)
	}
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
	prefix := c.className() + ":"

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
	return "control{class=" + c.className() +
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

// digestVaultArms closes the identity digest with the vault revision arms,
// each behind a presence word so an absent arm and an empty one never agree,
// and each list counted. Every byte a reaction to these classes acts on is
// here, in order: a notice, a lineage or an own-decision list the Hub repeats
// with one decision changed, added, dropped or moved is another control,
// never a repeat of the one already handled.
func (c Control) digestVaultArms(sum digestWriter) {
	sum.count(presence(c.Notice))

	if c.Notice != nil {
		sum.fields(c.Notice.ManifestCanonical, []byte(c.Notice.Outcome))
		sum.decisions(c.Notice.Decisions)
	}

	sum.count(presence(c.Lineage))

	if c.Lineage != nil {
		vaultID := c.Lineage.VaultID.UUID()
		sum.fields(vaultID[:])
		sum.count(len(c.Lineage.Versions))

		for _, version := range c.Lineage.Versions {
			sum.fields(version.ManifestCanonical)
			sum.decisions(version.Acceptances)
		}
	}

	sum.count(presence(c.OwnDecisions))

	if c.OwnDecisions != nil {
		vaultID := c.OwnDecisions.VaultID.UUID()
		sum.fields(vaultID[:])
		sum.count(len(c.OwnDecisions.Decisions))

		for _, decision := range c.OwnDecisions.Decisions {
			sum.fields(decision.Canonical, decision.IdentitySignature)
		}
	}
}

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

// className is the class text for keys and logs; an announcement that carries
// no class renders as "unknown" so it never shares a key with a real class.
func (c Control) className() string {
	if c.Class == "" {
		return unknownClass
	}

	return c.Class.String()
}
