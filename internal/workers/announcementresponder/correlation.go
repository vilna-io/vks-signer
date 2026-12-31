package announcementresponder

import (
	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/envelope"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// Every answer on the relay plane names what the envelope's signed header
// says, and nothing the routing projections beside it say: a peer that bent a
// projection and was answered from it would have made this node name
// unrelated work.

// relayAbout is what an answer about one relay envelope may say: the account
// and attempt the signed header names, and the envelope's message id. Before
// the header has decoded only the message id is known, and it is a routing
// label nobody signed.
type relayAbout struct {
	AccountID ids.AccountID
	AttemptID ids.AttemptID
	MessageID ids.MessageID
}

// signedCorrelation reads the values the SENDER signed. Everything past a
// successful header decode is correlated from here.
func signedCorrelation(header envelope.Header) relayAbout {
	return relayAbout{
		AccountID: ids.AccountID(header.AccountID),
		AttemptID: ids.AttemptID(header.AttemptID),
		MessageID: ids.MessageID(header.MessageID),
	}
}

// refuseShape is the stream error an envelope earns that this node could not
// authenticate: INVALID_ENVELOPE, naming the message and no attempt. Naming
// an attempt from bytes nobody's key stands behind would let anything that
// can write an attempt id speak about work it does not take part in.
func refuseShape(message string, messageID ids.MessageID) *pairing.SignerFrame {
	return streamError(pairing.ErrorInvalidEnvelope, message, ids.AttemptID{}, messageID)
}

// refuseRelay is the stream error an AUTHENTICATED envelope earns for itself:
// INVALID_ENVELOPE or ENVELOPE_REPLAY, naming the message and the attempt its
// signed header names.
func refuseRelay(code pairing.ErrorCode, message string, about relayAbout) *pairing.SignerFrame {
	return streamError(code, message, about.AttemptID, about.MessageID)
}

// streamError builds one stream error. The session stamps the session
// generation on before the frame is sent.
func streamError(
	code pairing.ErrorCode, message string, attemptID ids.AttemptID, messageID ids.MessageID,
) *pairing.SignerFrame {
	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	return &pairing.SignerFrame{
		Kind:  pairing.SignerFrameError,
		Error: pairing.NewStreamError(code, message, attemptID, messageID),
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

// announcement is one control announcement together with the subject an
// answer about it names.
//
// The two are separate facts. A control frame names its subject whole only for
// the account manifest (account and attempt) and the account closure
// (account); an activation or signing request names an attempt and leaves the
// account to its artifact; an invitation, a certificate and a decision
// request name nothing outside their artifact. So each handler decodes its
// artifact first and names the subject from what the frame and the artifact
// together say -- the frame's own fields first, where they disagree with the
// artifact's. Until then the subject is empty, and an answer about it is
// dropped rather than sent naming nothing.
//
// The Control is embedded because the handlers read it for everything else
// they do -- the canonical bytes, the attempt id, the announced deadline --
// and a wrapper that hid it would only be copied through.
type announcement struct {
	pairing.Control

	subject pairing.AnswerSubject
}

// announced wraps one frame with the subject the FRAME alone names.
//
//nolint:exhaustive // the other classes name their subject through their artifact.
func announced(control pairing.Control) announcement {
	var subject pairing.AnswerSubject

	// An incomplete subject is left empty: an answer about it is dropped.
	switch control.Class {
	case pairing.ControlAccountManifest:
		subject, _ = pairing.AttemptSubject(control.AccountID, control.AttemptID)
	case pairing.ControlAccountClosed:
		subject, _ = pairing.AccountSubject(control.AccountID)
	default:
	}

	return announcement{Control: control, subject: subject}
}

// forAttempt names the session a request of an attempt is about: the attempt
// the frame names, of the account its artifact names.
func (a announcement) forAttempt(accountID uuid.UUID) announcement {
	a.subject = attemptSubject(accountID, a.AttemptID)

	return a
}

// forIntent names the intent a decision request is about.
func (a announcement) forIntent(intent *artifacts.TransactionIntent) announcement {
	a.subject, _ = pairing.IntentSubject(
		ids.AccountID(intent.AccountID), ids.IntentID(intent.IntentID))

	return a
}

// forCertificate names the certificate a certificate frame carries: its
// account, key epoch and hash. A draft and its final have one hash, and so one
// subject.
func (a announcement) forCertificate(certificate *artifacts.AccountCertificate) announcement {
	a.subject, _ = pairing.CertificateSubject(
		ids.AccountID(certificate.AccountID), certificate.KeyEpoch, certificate.Hash())

	return a
}

// forVault names the vault version an invitation carries.
func (a announcement) forVault(manifest *artifacts.VaultManifest) announcement {
	a.subject, _ = pairing.VaultVersionSubject(
		ids.VaultID(manifest.VaultID), manifest.Hash())

	return a
}

// forLineage names the vault version a lineage frame is about: the vault the
// frame names and the version the lineage ends at. A lineage whose last
// version does not decode names none.
func (a announcement) forLineage() announcement {
	versions := a.Lineage.Versions
	if len(versions) == 0 {
		return a
	}

	last, err := artifacts.DecodeVaultManifest(versions[len(versions)-1].ManifestCanonical)
	if err != nil {
		return a
	}

	a.subject, _ = pairing.VaultVersionSubject(a.Lineage.VaultID, last.Hash())

	return a
}
