package announcement_responder

import (
	"crypto/sha256"
	"strings"

	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/envelope"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// Every refusal on the relay plane names the same axes, and where they come
// from is a safety decision rather than a detail: once the signed header has
// decoded it is the ONLY source, because a peer that bent a routing
// projection and was answered from that projection would have made this
// signer name unrelated work for the Hub to terminate.

// signedCorrelation reads the values the SENDER signed. Everything past a
// successful header decode is correlated from here, and the epoch is present
// because the signer read it.
func signedCorrelation(header envelope.Header) pairing.EnvelopeCorrelation {
	return pairing.EnvelopeCorrelation{
		AccountID:           ids.AccountIDFromUUID(header.AccountID),
		AccountManifestHash: []byte(header.AccountManifestHash),
		KeyEpoch:            new(header.KeyEpoch),
		AttemptID:           ids.AttemptIDFromUUID(header.AttemptID),
		MessageID:           ids.MessageIDFromUUID(header.MessageID),
	}
}

// refuseShape builds the answer a MALFORMED frame earns: the correlation
// labels that let the Hub find the bytes it relayed, and no attempt id at all.
//
// The absence is the point. Everything this answers is reachable
// without a key, so naming an attempt would let a peer end one it does not
// participate in; without a name the frame is the informational form the V1
// vocabulary already has and closes nothing. STALE_ATTEMPT is the
// code that form is spelled with.
func refuseShape(message string, about pairing.EnvelopeCorrelation) *pairing.SignerFrame {
	about.AttemptID = ids.AttemptID{}

	return refuseRelay(pairing.ErrorStaleAttempt, message, about)
}

// refuseRelay builds one attempt-scoped protocol error about a relay envelope.
// The session stamps this signer's identity and the session generation.
func refuseRelay(
	code pairing.ErrorCode, message string, about pairing.EnvelopeCorrelation,
) *pairing.SignerFrame {
	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	return &pairing.SignerFrame{
		Kind:  pairing.SignerFrameError,
		Error: pairing.NewEnvelopeRefusal(code, message, about),
	}
}

// acceptRelay builds the recipient's admission receipt. It carries the
// attempt id as well as the message id: the Hub completes a delivery only when
// recipient, message AND attempt all match, so a receipt naming the wrong
// attempt leaves the row pending and redelivered forever.
func acceptRelay(messageID ids.MessageID, attemptID ids.AttemptID) *pairing.SignerFrame {
	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	return &pairing.SignerFrame{
		Kind:          pairing.SignerFrameRelayAccepted,
		RelayAccepted: &pairing.RelayReceipt{MessageID: messageID, AttemptID: attemptID},
	}
}

// announcement is one control announcement together with everything a refusal
// about it may say.
//
// The two are separate facts, and treating them as one is what produced
// terminal answers nobody could act on. A control FRAME declares an account id
// and a key epoch for exactly one class of six (the account manifest); an
// activation or signing request names an attempt and nothing else; an
// invitation, a decision request and a certificate name no correlation axis at
// all. What every one of them DOES carry is a canonical artifact, and that
// artifact names the account, the manifest hash and the key epoch the work
// runs under — plus, for the two controls that have no attempt, the local
// resource the refusal is about.
//
// So each handler decodes its artifact first and enriches its announcement
// with what the artifact established; every refusal below is built from the
// result. Relay 0.3.0 asks for every correlation value known at the failure
// site, and this is where "known" is decided.
//
// The Control is embedded because the handlers read it for everything else
// they do — the canonical bytes, the attempt id, the announced deadline — and
// a wrapper that hid it would only be copied through.
type announcement struct {
	pairing.Control

	about pairing.ControlCorrelation
}

// announced wraps one frame with the correlation the FRAME declared, which is
// all a refusal may say before an artifact has decoded.
func announced(control pairing.Control) announcement {
	return announcement{Control: control, about: control.Correlation()}
}

// forAccount adds the account identifier, manifest hash and key epoch to
// announcement correlation, preserving its attempt identifier.
//
// Only canonical sha256 hashes are copied. Invalid hashes are omitted rather
// than reflecting unbounded peer-controlled bytes into a cached refusal.
// Together with fixed-width identifiers and uint64 epochs, this keeps refusal
// cache memory independent of the rejected payload's size.
func (a announcement) forAccount(accountID uuid.UUID, manifestHash string, keyEpoch uint64) announcement {
	a.about.AccountID = ids.AccountIDFromUUID(accountID)

	if canonicalHashShape(manifestHash) {
		a.about.AccountManifestHash = []byte(manifestHash)
	}

	a.about.KeyEpoch = &keyEpoch

	return a
}

// canonicalHashShape reports whether value is the shape of every canonical
// hash string: the sha256: prefix over exactly sha256.Size lowercase hex
// digits. It mirrors vks-core's validCanonicalHash (artifacts/vault_manifest.go)
// -- prefix, length and charset; the hex decode that closes that check is
// implied by a fixed even length over this charset -- for one local purpose:
// deciding whether a Hub-chosen hash string may travel inside a refusal's
// correlation. It is a shape check only; nothing is recomputed against any
// manifest here.
func canonicalHashShape(value string) bool {
	const prefix = "sha256:"

	digest, ok := strings.CutPrefix(value, prefix)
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

// forAttempt names the attempt an ARTIFACT binds, where the frame carries
// none of its own.
//
// It is the certificate's case: the frame declares no correlation axis at all,
// and the artifact names the key generation the account was born of. The wire
// contract asks for every value known at the failure site, and this is one of
// them — a refusal that named the account and the epoch but not the attempt
// would leave the Hub holding a key generation it has no reason to close.
func (a announcement) forAttempt(attemptID ids.AttemptID) announcement {
	a.about.AttemptID = attemptID

	return a
}

// contradicted is the correlation of an announcement whose OWN axes disagree
// with the artifact it carries.
//
// The frame's account id and attempt id stay: they are the Hub's own
// correlation for the announcement it has to terminate, and answering under
// the artifact's instead would name work the Hub never asked about. The
// manifest hash is the artifact's, because it is the one value neither side
// disputes — the hash of the bytes that arrived. The key epoch goes ABSENT:
// the two disagree about it, so this signer knows no epoch for this
// announcement, and a present one would pick the winner the refusal exists to
// say it cannot pick.
func (a announcement) contradicted(manifestHash string) announcement {
	a.about.AccountManifestHash = []byte(manifestHash)
	a.about.KeyEpoch = nil

	return a
}

// forVault enriches an invitation with the one thing its artifact establishes:
// the vault it is about. A vault names no account, no epoch and no attempt,
// and the refusal says so by leaving all three absent.
func (a announcement) forVault(vaultID uuid.UUID) announcement {
	a.about.ResourceID = resourceBytes(vaultID)

	return a
}

// forResource names the LOCAL resource a control without an attempt is about —
// the transaction a decision request or a signing attempt names. It is the one
// correlation value the wire cannot supply, because the identifier is this
// signer's own.
func (a announcement) forResource(resource uuid.UUID) announcement {
	a.about.ResourceID = resourceBytes(resource)

	return a
}

func resourceBytes(id uuid.UUID) []byte {
	out := id

	return out[:]
}
