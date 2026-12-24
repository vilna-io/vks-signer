package pairing_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// Two announcements of the same due control must land in one queue slot, and
// two different ones must never. Both halves are asserted here because a key
// that is constant satisfies the first alone, and a key that is random
// satisfies the second alone.
func TestControlKeyIdentifiesTheDueControlRatherThanTheFrame(t *testing.T) {
	t.Parallel()

	attempt := ids.AttemptID(uuid.New())

	first := pairing.Control{
		Class: pairing.ControlSigningAttempt, AttemptID: attempt,
		Canonical: []byte("intent-bytes"), StartsAtUnixMs: 10, DeadlineUnixMs: 1000,
	}
	// The same attempt, re-announced on a later reconciliation pass with the
	// Hub's restamped start and an extended deadline: the same due control, so
	// the same slot AND the same identity.
	repeat := pairing.Control{
		Class: pairing.ControlSigningAttempt, AttemptID: attempt,
		Canonical: []byte("intent-bytes"), StartsAtUnixMs: 500, DeadlineUnixMs: 9000,
	}
	other := pairing.Control{
		Class: pairing.ControlSigningAttempt, AttemptID: ids.AttemptID(uuid.New()),
		Canonical: []byte("intent-bytes"), StartsAtUnixMs: 10, DeadlineUnixMs: 1000,
	}

	require.Equal(t, first.Key(), repeat.Key(), "a re-announced attempt must coalesce into one slot")
	require.Equal(t, first.IdentityDigest(), repeat.IdentityDigest(),
		"restamped timing made a re-announcement look like a different control")
	require.NotEqual(t, first.Key(), other.Key(), "two Hub-minted attempts must not share a slot")
}

// The exclusion that keeps a live ceremony alive. The Hub restamps starts_at
// on every reconciliation pass and extends a deadline as an attempt makes
// progress; if either moved the identity, its own re-announcement would read
// as a contradiction and be answered with an attempt-terminal error — the Hub
// would kill its own DKG on its own tick.
func TestTimingIsOutsideAControlsIdentity(t *testing.T) {
	t.Parallel()

	base := pairing.Control{
		Class:     pairing.ControlAccountManifest,
		AttemptID: ids.AttemptID(uuid.New()),
		AccountID: ids.AccountID(uuid.New()),
		Canonical: []byte("challenge"),
	}

	restamped := base
	restamped.StartsAtUnixMs = base.StartsAtUnixMs + 60_000

	extended := base
	extended.DeadlineUnixMs = base.DeadlineUnixMs + 300_000

	both := restamped
	both.DeadlineUnixMs = extended.DeadlineUnixMs

	for name, changed := range map[string]pairing.Control{
		"a restamped start":    restamped,
		"an extended deadline": extended,
		"both at once":         both,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, base.IdentityDigest(), changed.IdentityDigest(),
				"%s changed which due control this is", name)
			require.Equal(t, base.Key(), changed.Key())
		})
	}
}

// An invitation carries no identifier at all on the wire -- it is the manifest
// bytes and nothing else -- so its identity has to come from those bytes. A
// key that ignored them would coalesce two unrelated invitations into one.
func TestControlKeyOfAnIdentifierlessAnnouncementFollowsItsArtifact(t *testing.T) {
	t.Parallel()

	first := pairing.Control{Class: pairing.ControlVaultInvitation, Canonical: []byte("manifest-a")}
	same := pairing.Control{Class: pairing.ControlVaultInvitation, Canonical: []byte("manifest-a")}
	other := pairing.Control{Class: pairing.ControlVaultInvitation, Canonical: []byte("manifest-b")}

	require.Equal(t, first.Key(), same.Key())
	require.NotEqual(t, first.Key(), other.Key(), "two different manifests must not share a slot")
}

// The class is part of the key, not assumed distinct by the identifier: an
// untrusted Hub may mint the same attempt bytes for two different classes, and
// two unrelated controls sharing a slot is the confusion the bound must not
// have.
func TestControlKeySeparatesClassesSharingAnIdentifier(t *testing.T) {
	t.Parallel()

	attempt := ids.AttemptID(uuid.New())

	activation := pairing.Control{Class: pairing.ControlActivationRequest, AttemptID: attempt}
	signing := pairing.Control{Class: pairing.ControlSigningAttempt, AttemptID: attempt}

	require.NotEqual(t, activation.Key(), signing.Key())
}

// The same for the closed peer-error vocabulary, whose action is fixed per
// code: two codes rendering as one name would misreport which action was taken.
func TestEveryErrorCodeIsNamedDistinctly(t *testing.T) {
	t.Parallel()

	seen := make(map[string]pairing.ErrorCode, len(pairing.ErrorCodes()))

	for _, code := range pairing.ErrorCodes() {
		name := code.String()

		previous, duplicate := seen[name]
		require.False(t, duplicate, "codes %d and %d share the name %q", previous, code, name)

		seen[name] = code
	}

	require.Equal(t, "UNSPECIFIED", pairing.ErrorUnspecified.String())
	require.Equal(t, "SESSION_PREEMPTED", pairing.ErrorSessionPreempted.String())
}

// A code a later contract added is carried as its number and reads as
// unknown: it must not borrow the name, and so the action, of a declared one.
func TestACodeThisBuildDoesNotDeclareReadsAsUnknown(t *testing.T) {
	t.Parallel()

	later := pairing.ErrorCode(99)

	require.NotContains(t, pairing.ErrorCodes(), later)
	require.Equal(t, "UNKNOWN", later.String())

	for _, code := range pairing.ErrorCodes() {
		require.NotEqual(t, "UNKNOWN", code.String(), "declared code %d reads as unknown", uint32(code))
	}
}

// The name statuses are the third closed vocabulary on this wire, and the
// only one whose unknown value must be TOLERATED rather than refused: a Hub
// speaking a later contract may answer with a status this build has no name
// for, and a name is never a reason to end a session. The list is what the
// adapter's own mapping is held against.
func TestEverySignerNameStatusIsNamedDistinctly(t *testing.T) {
	t.Parallel()

	seen := make(map[string]pairing.SignerNameStatus, len(pairing.SignerNameStatuses()))

	for _, status := range pairing.SignerNameStatuses() {
		name := status.String()

		previous, duplicate := seen[name]
		require.False(t, duplicate, "statuses %d and %d share the name %q", previous, status, name)

		seen[name] = status
	}

	require.Equal(t, "UNSPECIFIED", pairing.SignerNameUnspecified.String())
	require.Equal(t, "CONFLICT", pairing.SignerNameConflict.String())
	require.Equal(t, "UNSPECIFIED", pairing.SignerNameStatus(99).String(),
		"a status this build has no name for must read as the unspecified one, not panic")
}

// The class names are the text the semantic key and the logs carry, so they
// stay what they were before the classes became string enums.
func TestClassNamesAreTheirPublishedText(t *testing.T) {
	t.Parallel()

	control := make([]string, 0, len(pairing.ControlClassValues()))
	for _, class := range pairing.ControlClassValues() {
		control = append(control, class.String())
	}

	require.Equal(t, []string{
		"vault_invitation", "account_manifest", "activation_request", "account_certificate",
		"transaction_decision", "signing_attempt", "account_closed",
		"vault_revision_notice", "vault_lineage", "own_decisions",
	}, control)

	response := make([]string, 0, len(pairing.ResponseClassValues()))
	for _, class := range pairing.ResponseClassValues() {
		response = append(response, class.String())
	}

	require.Equal(t, []string{
		"vault_acceptance", "key_attestation", "activation_attestation",
		"certificate_acceptance", "transaction_approval", "transaction_result",
	}, response)
}

// The secret boundary, on the one type in this package that carries
// ciphertext. Stringer covers five verbs; the rest reach the reflection
// printer, which reads the field and prints the bytes -- so every verb is
// checked, not just %v.
func TestEnvelopeNeverPrintsItsCiphertextUnderAnyVerb(t *testing.T) {
	t.Parallel()

	secret := []byte("PLAINTEXT-SHAPED-CIPHERTEXT")
	value := pairing.Envelope{
		Ciphertext:    secret,
		Encapsulation: []byte("ENCAPSULATION"),
		MessageID:     ids.MessageID(uuid.New()),
	}

	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%b", "%o", "%c", "%U", "%p"} {
		rendered := fmt.Sprintf(verb, value)
		require.NotContains(t, rendered, string(secret), "verb %s printed the ciphertext", verb)
		require.NotContains(t, rendered, "ENCAPSULATION", "verb %s printed the encapsulation", verb)
		// The hexadecimal rendering of the same bytes is the other way out.
		require.NotContains(t, rendered, hex.EncodeToString(secret), "verb %s printed the ciphertext in hex", verb)
	}
}

// An envelope reached through a struct field is the shape that actually
// happens: the reader hands a frame, not a bare envelope, to the log.
func TestEnvelopeStaysRedactedInsideAFrame(t *testing.T) {
	t.Parallel()

	secret := []byte("PLAINTEXT-SHAPED-CIPHERTEXT")
	frame := pairing.HubFrame{
		Kind:     pairing.HubFrameEnvelope,
		Envelope: &pairing.Envelope{Ciphertext: secret},
	}

	require.NotContains(t, fmt.Sprintf("%+v", frame), string(secret))
}

// encoding/json would base64 the ciphertext and report no error at all, so the
// only safe answer is a loud one.
func TestEnvelopeRefusesToBeSerialized(t *testing.T) {
	t.Parallel()

	_, err := json.Marshal(pairing.Envelope{Ciphertext: []byte("secret")})

	require.Error(t, err)
}

// A control frame's log line reproduces identifiers and shape, never the
// artifact it carries.
func TestControlRendersItsIdentifiersWithoutItsArtifact(t *testing.T) {
	t.Parallel()

	accountID := ids.AccountID(uuid.New())
	value := pairing.Control{
		Class: pairing.ControlAccountCertificate, AccountID: accountID, Canonical: []byte("CERTIFICATE-BYTES"),
	}

	rendered := fmt.Sprintf("%v", value)

	require.Contains(t, rendered, accountID.String())
	require.Contains(t, rendered, "certificate")
	require.NotContains(t, rendered, "CERTIFICATE-BYTES")
}

// A zero identifier is this vocabulary's only "absent", which is what lets the
// key fall back to the artifact digest. If a zero attempt were treated as
// present, every identifierless announcement would share one slot.
func TestZeroIdentifiersReadAsAbsent(t *testing.T) {
	t.Parallel()

	var control pairing.Control

	require.True(t, control.AttemptID.IsZero())
	require.Contains(t, string(control.Key()), "artifact:")
	require.True(t, bytes.Contains([]byte(control.Key()), []byte("unknown")))
}

// The two-round certificate sends the same canonical bytes twice: first as a
// draft with no acceptances, then complete with all of them.
// Keying on the artifact alone would coalesce the second round
// into the first and lose the activation, so the key covers everything the
// announcement carries.
func TestTheTwoCertificateRoundsDoNotShareAKey(t *testing.T) {
	t.Parallel()

	certificate := []byte("the same certificate bytes, both rounds")

	draft := pairing.Control{Class: pairing.ControlAccountCertificate, Canonical: certificate}

	final := pairing.Control{
		Class:     pairing.ControlAccountCertificate,
		Canonical: certificate,
		Acceptances: []pairing.SignedArtifact{
			{Canonical: []byte("owner"), IdentitySignature: []byte("sig-owner")},
			{Canonical: []byte("limits"), IdentitySignature: []byte("sig-limits")},
		},
	}

	require.NotEqual(t, draft.Key(), final.Key(),
		"the complete certificate would coalesce into the draft and the activation would be lost")
	require.NotEqual(t, draft.IdentityDigest(), final.IdentityDigest())
}

// Two announcements are the same due control only if everything that decides
// WHICH ONE IT IS agrees. The digest is what makes that a decidable question
// rather than a hopeful one, so it has to move when any of those fields does —
// and the timing fields, which the test above pins as excluded, are the only
// ones it must ignore.
func TestTheIdentityDigestMovesWithEveryFieldItCovers(t *testing.T) {
	t.Parallel()

	base := pairing.Control{Class: pairing.ControlSigningAttempt, Canonical: []byte("intent")}

	// One row per axis the digest covers, so every axis is proved to enter it.
	// configuration_hash left the vocabulary with the group/account rename; the
	// account manifest hash has TWO successors here: inside the artifact bytes
	// of every class that carries one (the "artifact" row), and as the
	// closure's own field on the one class that carries no artifact at all --
	// which is also why the "reason" and "account manifest hash" rows exist.
	changes := map[string]func(*pairing.Control){
		"class":     func(c *pairing.Control) { c.Class = pairing.ControlActivationRequest },
		"artifact":  func(c *pairing.Control) { c.Canonical = []byte("another intent") },
		"key epoch": func(c *pairing.Control) { c.KeyEpoch = 3 },
		"account":   func(c *pairing.Control) { c.AccountID = ids.AccountID(uuid.New()) },
		"attempt":   func(c *pairing.Control) { c.AttemptID = ids.AttemptID(uuid.New()) },
		"quorum": func(c *pairing.Control) {
			c.QuorumSignerIDs = []ids.SignerID{ids.SignerID(uuid.New())}
		},
		"acceptances": func(c *pairing.Control) {
			c.Acceptances = []pairing.SignedArtifact{{Canonical: []byte("a"), IdentitySignature: []byte("s")}}
		},
		"account manifest hash": func(c *pairing.Control) { c.AccountManifestHash = "sha256:abcd" },
	}

	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			changed := base
			change(&changed)

			require.NotEqual(t, base.IdentityDigest(), changed.IdentityDigest(),
				"two announcements differing in their %s hash alike", name)
		})
	}
}

// The digest length-prefixes every field it writes, so no two different field
// splits can hash alike — without that, {"ab", ""} and {"a", "b"} agree.
//
// The pair is built from ONE acceptance's two variable-length fields: both
// controls below write the same acceptance count and the same two fields, and
// differ only in where the boundary between them falls.
func TestTheIdentityDigestCannotBeConfusedByFieldBoundaries(t *testing.T) {
	t.Parallel()

	left := pairing.Control{
		Class:       pairing.ControlAccountCertificate,
		Acceptances: []pairing.SignedArtifact{{Canonical: []byte("ab"), IdentitySignature: nil}},
	}

	right := pairing.Control{
		Class:       pairing.ControlAccountCertificate,
		Acceptances: []pairing.SignedArtifact{{Canonical: []byte("a"), IdentitySignature: []byte("b")}},
	}

	require.NotEqual(t, left.IdentityDigest(), right.IdentityDigest())
}

// A closure reason is untrusted free text rather than part of which account
// closure is due. Varying it must coalesce while the manifest binding remains
// the same, or a hostile Hub can occupy one lane entry per chosen reason.
func TestAClosureReasonDoesNotChangeItsDueControlIdentity(t *testing.T) {
	t.Parallel()

	left := pairing.Control{
		Class:               pairing.ControlAccountClosed,
		Reason:              "first valid reason",
		AccountManifestHash: "sha256:abcd",
	}

	right := pairing.Control{
		Class:               pairing.ControlAccountClosed,
		Reason:              "another valid reason",
		AccountManifestHash: left.AccountManifestHash,
	}

	require.Equal(t, left.IdentityDigest(), right.IdentityDigest())
	require.Equal(t, left.Key(), right.Key())
}

// The digest also counts each LIST it writes, and that is a second boundary
// question the field prefixes above do not answer. One acceptance writes two
// length-prefixed fields and two quorum members write two more, so without a
// count per list a certificate carrying one acceptance and an activation
// request naming two signers write exactly the same fields in the same order.
func TestTheIdentityDigestCannotBeConfusedByListBoundaries(t *testing.T) {
	t.Parallel()

	first, second := uuid.New(), uuid.New()

	acceptances := pairing.Control{
		Class: pairing.ControlAccountCertificate,
		Acceptances: []pairing.SignedArtifact{
			{Canonical: first[:], IdentitySignature: second[:]},
		},
	}

	quorum := pairing.Control{
		Class:           pairing.ControlAccountCertificate,
		QuorumSignerIDs: []ids.SignerID{ids.SignerID(first), ids.SignerID(second)},
	}

	require.NotEqual(t, acceptances.IdentityDigest(), quorum.IdentityDigest(),
		"one acceptance and two quorum members hash alike, so two unrelated controls share a queue slot")
}
