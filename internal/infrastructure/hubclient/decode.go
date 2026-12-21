package hubclient

import (
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/protocol"
	"github.com/vilna-io/vks-core/support"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// decodeHubFrame reads one inbound frame into the product vocabulary.
//
// A frame with no payload this build recognises -- none at all, or one a later
// contract added, which the Protobuf runtime keeps as an unknown field --
// decodes as HubFrameUnknown without an error. The schema only grows, so such
// a frame is a peer speaking a newer contract, not a broken one: the session
// answers it after the handshake and gives up the attempt before it.
//
// The two planes are decoded separately because they are separate: the session
// and relay classes carry their own structure, while the seven control classes
// all become one Control differing only in which axes the contract gives them.
func decodeHubFrame(frame *relayv1.HubFrame) (pairing.HubFrame, error) {
	decoded, handled, err := decodeSessionFrame(frame)
	if handled {
		return decoded, err
	}

	return decodeControlAnnouncement(frame)
}

// decodeSessionFrame handles the classes that are not control announcements,
// reporting whether it recognized the payload at all.
//
//nolint:exhaustive // the control classes are the other half of this split; the default arm hands them on.
func decodeSessionFrame(frame *relayv1.HubFrame) (pairing.HubFrame, bool, error) {
	switch frame.WhichPayload() {
	case relayv1.HubFrame_HubHello_case:
		decoded, err := decodeHubHello(frame.GetHubHello())

		return decoded, true, err
	case relayv1.HubFrame_UpdateRequired_case:
		decoded, err := decodeUpdateRequired(frame.GetUpdateRequired())

		return decoded, true, err
	case relayv1.HubFrame_Heartbeat_case:
		decoded, err := decodeHeartbeatFrame(frame.GetHeartbeat())

		return decoded, true, err
	case relayv1.HubFrame_MpcRelay_case:
		decoded, err := decodeEnvelopeFrame(frame.GetMpcRelay())

		return decoded, true, err
	case relayv1.HubFrame_RelayStored_case:
		decoded, err := decodeRelayStored(frame.GetRelayStored())

		return decoded, true, err
	case relayv1.HubFrame_ProtocolError_case:
		decoded, err := decodeErrorFrame(frame.GetProtocolError())

		return decoded, true, err
	case relayv1.HubFrame_CeremonyAbort_case:
		decoded, err := decodeCeremonyAbort(frame.GetCeremonyAbort())

		return decoded, true, err
	default:
		var none pairing.HubFrame

		return none, false, nil
	}
}

// decodeControlAnnouncement handles the seven control classes, and reads
// everything else as a frame this build does not know.
//
//nolint:exhaustive // the session classes are handled before this is reached; the default arm reads the rest as unknown.
func decodeControlAnnouncement(frame *relayv1.HubFrame) (pairing.HubFrame, error) {
	switch frame.WhichPayload() {
	case relayv1.HubFrame_VaultInvitation_case:
		//nolint:exhaustruct_v5 // an invitation carries the vault manifest and no correlation axis at all.
		return controlFrame(pairing.Control{
			Class: pairing.ControlVaultInvitation, Canonical: frame.GetVaultInvitation().GetManifestCanonical(),
		}), nil
	case relayv1.HubFrame_AccountManifest_case:
		return decodeAccountManifest(frame.GetAccountManifest())
	case relayv1.HubFrame_ActivationRequest_case:
		return decodeActivationRequest(frame.GetActivationRequest())
	case relayv1.HubFrame_AccountCertificate_case:
		return decodeAccountCertificate(frame.GetAccountCertificate())
	case relayv1.HubFrame_TransactionDecisionRequest_case:
		//nolint:exhaustruct_v5 // a decision request carries the intent and no correlation axis at all.
		return controlFrame(pairing.Control{
			Class:     pairing.ControlTransactionDecision,
			Canonical: frame.GetTransactionDecisionRequest().GetIntentCanonical(),
		}), nil
	case relayv1.HubFrame_SigningAttemptRequest_case:
		return decodeSigningAttempt(frame.GetSigningAttemptRequest())
	case relayv1.HubFrame_AccountClosed_case:
		return decodeAccountClosed(frame.GetAccountClosed())
	default:
		//nolint:exhaustruct_v5 // a tagged union: an unknown frame carries no arm at all.
		return pairing.HubFrame{Kind: pairing.HubFrameUnknown}, nil
	}
}

// decodeHubHello reads the Hub's hello. A field that does not decode is
// reported as undecodable, not unmappable, and the frame keeps its kind, as a
// refusal does: a hello this signer cannot read ends one connection attempt
// (or, inside a session, the session), and it must never be what ends the
// process.
func decodeHubHello(wire *relayv1.HubHello) (pairing.HubFrame, error) {
	hubID, hubErr := decodeUUID(wire.GetHubId(), "hub_id")
	signerID, signerErr := decodeSignerID(wire.GetSignerId(), "signer_id")
	hubRelease, releaseErr := decodeRelease(wire.GetHubReleaseVersion(), "hub_release_version")
	status, statusErr := decodeSupportStatus(wire.GetSupport())

	return frameOf(pairing.HubFrameHello, func(f *pairing.HubFrame) {
		f.Hello = &pairing.HubHello{
			HubID:                ids.HubID(hubID),
			SignerID:             signerID,
			HubIdentityPublicKey: wire.GetHubIdentityPublicKey(),
			Nonce:                wire.GetNonce(),
			SentAtUnixMs:         wire.GetSentAtUnixMs(),
			ProtocolVersion:      decodeProtocolVersion(wire.GetProtocolVersion()),
			HubRelease:           hubRelease,
			Support:              status,
			IdentitySignature:    wire.GetIdentitySignature(),
			// Read here, verified above this adapter: these two are the Hub's
			// answer about a display name, so nothing in this decode may fail
			// on them and the session that receives them reads them only once
			// the signed body has verified.
			SignerName:       wire.GetSignerName(),
			SignerNameStatus: decodeSignerNameStatus(wire.GetSignerNameStatus()),
		}
	}), foldComplaints(hubErr, signerErr, releaseErr, statusErr)
}

// decodeUpdateRequired reads the Hub's signed refusal of a hello. A field
// that does not decode is reported as undecodable, not unmappable, and the
// frame keeps its kind: a refusal this signer cannot read is one failed
// connection attempt, and it must never be what ends the process. Whether
// the refusal is the Hub's at all is decided above this adapter, by its
// signature.
func decodeUpdateRequired(wire *relayv1.UpdateRequired) (pairing.HubFrame, error) {
	hubID, hubErr := decodeUUID(wire.GetHubId(), "hub_id")
	signerID, signerErr := decodeSignerID(wire.GetSignerId(), "signer_id")

	minimum, releaseErr := support.ParseRelease(wire.GetMinimumRelease())
	if releaseErr != nil {
		releaseErr = werr.Wrapf(releaseErr, "decoding minimum_release")
	}

	return frameOf(pairing.HubFrameUpdateRequired, func(f *pairing.HubFrame) {
		f.UpdateRequired = &pairing.UpdateRequired{
			HubID:             ids.HubID(hubID),
			SignerID:          signerID,
			HelloNonce:        wire.GetHelloNonce(),
			MinimumRelease:    minimum,
			Reason:            support.Reason(wire.GetReason()),
			Detail:            wire.GetDetail(),
			SentAtUnixMs:      wire.GetSentAtUnixMs(),
			IdentitySignature: wire.GetIdentitySignature(),
		}
	}), foldComplaints(hubErr, signerErr, releaseErr)
}

// decodeSupportStatus reads the Hub's support status as the signed body
// carries it. The state is passed through as a number, known or not: the
// signature covers that number, and a state this build does not name is read
// as unknown above this adapter.
func decodeSupportStatus(wire *relayv1.SupportStatus) (support.Status, error) {
	latest, err := decodeRelease(wire.GetLatestRelease(), "support.latest_release")
	if err != nil {
		return support.Status{}, err
	}

	return support.Status{
		State:                support.State(wire.GetState()),
		LatestRelease:        latest,
		SupportedUntilUnixMs: wire.GetSupportedUntilUnixMs(),
		UpdateRequired:       wire.GetUpdateRequired(),
		Reason:               support.Reason(wire.GetReason()),
		Detail:               wire.GetDetail(),
	}, nil
}

// decodeRelease reads a MAJOR.MINOR.PATCH release field. Structural
// validation has already checked its form; the hello folds a failure here
// into an undecodable complaint, like every field it carries.
func decodeRelease(raw, field string) (support.Release, error) {
	release, err := support.ParseRelease(raw)
	if err != nil {
		return support.Release{}, unmappable("decoding %s: %s", field, err)
	}

	return release, nil
}

func decodeHeartbeatFrame(wire *relayv1.Heartbeat) (pairing.HubFrame, error) {
	signerID, signerErr := decodeSignerID(wire.GetSignerId(), "signer_id")

	return frameOf(pairing.HubFrameHeartbeat, func(f *pairing.HubFrame) {
		f.Heartbeat = &pairing.Heartbeat{
			SignerID:          signerID,
			SessionGeneration: wire.GetSessionGeneration(),
			SentAtUnixMs:      wire.GetSentAtUnixMs(),
		}
	}), foldComplaints(signerErr)
}

// decodeAccountManifest reads the announcement that starts one DKG attempt.
//
// It replaced a frame that carried only a configuration hash, and the
// difference is the whole point of the 0.3.0 break: the manifest travels
// WHOLE, so the signer checks the vault hash inside it against the vault it
// accepted instead of trusting a reference the Hub composed. Nothing here
// interprets those bytes -- that is domain/artifact's job -- but they are what
// reaches the worker seam, and the hash the coalescing key needs is derived
// from them rather than announced beside them.
func decodeAccountManifest(wire *relayv1.AccountManifest) (pairing.HubFrame, error) {
	accountID, accountErr := decodeUUID(wire.GetAccountId(), "account_id")
	attemptID, attemptErr := decodeUUID(wire.GetAttemptId(), "attempt_id")

	//nolint:exhaustruct_v5 // an account manifest announcement names no quorum and carries no acceptances.
	return controlFrame(pairing.Control{
		Class:          pairing.ControlAccountManifest,
		Canonical:      wire.GetManifestCanonical(),
		AccountID:      ids.AccountID(accountID),
		AttemptID:      ids.AttemptID(attemptID),
		KeyEpoch:       wire.GetKeyEpoch(),
		StartsAtUnixMs: wire.GetStartsAtUnixMs(),
		DeadlineUnixMs: wire.GetAttemptDeadlineUnixMs(),
	}), foldComplaints(accountErr, attemptErr)
}

// foldComplaints classifies malformed fields inside a known frame class without
// turning them into an unmappable frame. Control messages, receipts,
// protocol errors, and heartbeats retain their frame identity so bad peer input
// cannot force a process restart and destroy unrelated native attempts.
func foldComplaints(errs ...error) error {
	var complaints []error

	for _, err := range errs {
		if err != nil {
			complaints = append(complaints, undecodable("%s", werr.OneLine(err)))
		}
	}

	return werr.Wrap(errors.Join(complaints...))
}

func decodeActivationRequest(wire *relayv1.ActivationRequest) (pairing.HubFrame, error) {
	attemptID, attemptErr := decodeUUID(wire.GetAttemptId(), "attempt_id")
	quorum, quorumErr := decodeQuorum(wire.GetQuorumSignerIds())

	//nolint:exhaustruct_v5 // an activation request names no account or epoch of its own.
	return controlFrame(pairing.Control{
		Class:           pairing.ControlActivationRequest,
		Canonical:       wire.GetChallengeCanonical(),
		AttemptID:       ids.AttemptID(attemptID),
		QuorumSignerIDs: quorum,
		// Preserve the announced attempt deadline. Zero leaves deadline selection
		// to the immutable parent window rather than inventing a deadline here.
		DeadlineUnixMs: wire.GetAttemptDeadlineUnixMs(),
	}), foldComplaints(attemptErr, quorumErr)
}

func decodeAccountCertificate(wire *relayv1.AccountCertificate) (pairing.HubFrame, error) {
	acceptances := make([]pairing.SignedArtifact, 0, len(wire.GetAcceptances()))
	for _, acceptance := range wire.GetAcceptances() {
		acceptances = append(acceptances, pairing.SignedArtifact{
			Canonical:         acceptance.GetCanonical(),
			IdentitySignature: acceptance.GetIdentitySignature(),
		})
	}

	//nolint:exhaustruct_v5 // a certificate carries its artifact and its acceptances and nothing else.
	return controlFrame(pairing.Control{
		Class:       pairing.ControlAccountCertificate,
		Canonical:   wire.GetCertificateCanonical(),
		Acceptances: acceptances,
	}), nil
}

func decodeSigningAttempt(wire *relayv1.SigningAttemptRequest) (pairing.HubFrame, error) {
	attemptID, attemptErr := decodeUUID(wire.GetAttemptId(), "attempt_id")
	quorum, quorumErr := decodeQuorum(wire.GetQuorumSignerIds())

	//nolint:exhaustruct_v5 // a signing attempt names no account, epoch or start of its own.
	return controlFrame(pairing.Control{
		Class:           pairing.ControlSigningAttempt,
		Canonical:       wire.GetIntentCanonical(),
		AttemptID:       ids.AttemptID(attemptID),
		QuorumSignerIDs: quorum,
		DeadlineUnixMs:  wire.GetAttemptDeadlineUnixMs(),
	}), foldComplaints(attemptErr, quorumErr)
}

// decodeAccountClosed reads the Hub's terminal statement about one account.
//
// The statement IS the frame: it carries no canonical artifact, so the
// manifest hash it binds the closure to arrives as its own field and is
// carried as the string the Hub compares -- the bytes of "sha256:"+hex, not a
// re-encoding of them. The reason travels verbatim too: it is the Hub's word
// for why, and translating it here would be this signer choosing the failure
// code an operator reads.
func decodeAccountClosed(wire *relayv1.AccountClosed) (pairing.HubFrame, error) {
	accountID, accountErr := decodeUUID(wire.GetAccountId(), "account_id")

	//nolint:exhaustruct_v5 // a closure names an account and no artifact, attempt, epoch or window.
	return controlFrame(pairing.Control{
		Class:               pairing.ControlAccountClosed,
		AccountID:           ids.AccountID(accountID),
		AccountManifestHash: string(wire.GetAccountManifestHash()),
		Reason:              wire.GetReason(),
	}), foldComplaints(accountErr)
}

// decodeCeremonyAbort reads the Hub's own statement that one ceremony
// attempt is over.
//
// It is decoded here, inside decodeSessionFrame's own switch, rather than
// through decodeControlAnnouncement: an abort must reach a run that can be
// holding the control strand for the whole of a multi-round ceremony, so it
// travels the MPC lane (route(), transport/announcementresponder) the way
// an attempt-terminal protocol error already does, not the control lane
// every class decodeControlAnnouncement builds for.
//
// The frame carries no reason, and none is read here: the Hub states the
// fact that the attempt is over, and what this signer records locally about
// it is the worker layer's decision, not this adapter's.
func decodeCeremonyAbort(wire *relayv1.CeremonyAbort) (pairing.HubFrame, error) {
	attemptID, attemptErr := decodeUUID(wire.GetAttemptId(), "attempt_id")
	accountID, accountErr := decodeUUID(wire.GetAccountId(), "account_id")

	return frameOf(pairing.HubFrameCeremonyAbort, func(f *pairing.HubFrame) {
		f.CeremonyAbort = &pairing.CeremonyAbort{
			AttemptID:           ids.AttemptID(attemptID),
			AccountID:           ids.AccountID(accountID),
			AccountManifestHash: string(wire.GetAccountManifestHash()),
		}
	}), foldComplaints(attemptErr, accountErr)
}

// decodeEnvelopeFrame preserves the envelope class and every decodable
// correlation field alongside ErrUndecodableFrame. Malformed attempt data
// must not become a process-terminal unknown-frame error.
func decodeEnvelopeFrame(wire *relayv1.RelayEnvelope) (pairing.HubFrame, error) {
	value, err := decodeEnvelope(wire)

	return frameOf(pairing.HubFrameEnvelope, func(f *pairing.HubFrame) { f.Envelope = &value }), err
}

// decodeEnvelope decodes every field independently and reports the first
// complaint, rather than returning at the first one.
//
// That is what makes the refusal useful: the Hub is told which attempt and
// which message this signer could not accept, and it can only be told with
// the identifiers that survived. A decoder that gave up at message_id would
// answer an INVALID_ENVELOPE naming nothing at all.
func decodeEnvelope(wire *relayv1.RelayEnvelope) (pairing.Envelope, error) {
	var complaints []error

	// Every complaint is re-reported through the class-preserving sentinel:
	// the field decoders below are shared with the session plane, where the
	// same failure IS process-terminal, and inside an envelope it must not be.
	keep := func(err error) {
		if err != nil {
			complaints = append(complaints, undecodable("%s", werr.OneLine(err)))
		}
	}

	messageID, err := decodeUUID(wire.GetMessageId(), "message_id")
	keep(err)

	accountID, err := decodeUUID(wire.GetAccountId(), "account_id")
	keep(err)

	attemptID, err := decodeUUID(wire.GetAttemptId(), "attempt_id")
	keep(err)

	sender, err := decodeSignerID(wire.GetSenderSignerId(), "sender_signer_id")
	keep(err)

	recipient, err := decodeSignerID(wire.GetRecipientSignerId(), "recipient_signer_id")
	keep(err)

	// The signed header is opaque to the Hub but not to this signer: a header
	// that does not decode cannot be the one the sender signed, and finding
	// that out here is what turns a truncated frame into a named refusal
	// instead of a failure three layers deeper.
	keep(decodableHeader(wire.GetHeaderCanonical()))

	return pairing.Envelope{
		HeaderCanonical:     wire.GetHeaderCanonical(),
		Encapsulation:       wire.GetEncapsulation(),
		Ciphertext:          wire.GetCiphertext(),
		SenderSignature:     wire.GetSenderSignature(),
		ProtocolVersion:     decodeProtocolVersion(wire.GetProtocolVersion()),
		MessageID:           ids.MessageID(messageID),
		AccountID:           ids.AccountID(accountID),
		AccountManifestHash: wire.GetAccountManifestHash(),
		KeyEpoch:            wire.GetKeyEpoch(),
		AttemptID:           ids.AttemptID(attemptID),
		Suite:               protocol.Suite(wire.GetSuite()),
		SenderSignerID:      sender,
		RecipientSignerID:   recipient,
		Round:               wire.GetRound(),
		Sequence:            wire.GetSequence(),
		IssuedAtUnixMs:      wire.GetIssuedAtUnixMs(),
		ExpiresAtUnixMs:     wire.GetExpiresAtUnixMs(),
	}, werr.Wrap(errors.Join(complaints...))
}

// decodableHeader reports whether the signed routing header parses at all.
func decodableHeader(canonicalBytes []byte) error {
	_, err := envelope.DecodeHeader(canonicalBytes)
	if err != nil {
		return undecodable("decoding the envelope header: %s", err)
	}

	return nil
}

func decodeRelayStored(wire *relayv1.RelayStored) (pairing.HubFrame, error) {
	receipt, err := decodeReceipt(wire.GetMessageId(), wire.GetAttemptId())

	return frameOf(pairing.HubFrameRelayStored, func(f *pairing.HubFrame) { f.RelayStored = &receipt }), err
}

// decodeReceipt reads both identifiers independently and reports every
// complaint, so the correlation that DID decode survives the one that did not
// -- the same shape decodeEnvelope uses, and for the same reason.
func decodeReceipt(rawMessage, rawAttempt []byte) (pairing.RelayReceipt, error) {
	messageID, messageErr := decodeUUID(rawMessage, "message_id")
	attemptID, attemptErr := decodeUUID(rawAttempt, "attempt_id")

	return pairing.RelayReceipt{
		MessageID: ids.MessageID(messageID),
		AttemptID: ids.AttemptID(attemptID),
	}, foldComplaints(messageErr, attemptErr)
}

// decodeErrorFrame reads a protocol error. A frame with no code, or with
// malformed correlation identifiers, keeps its class and reports the
// undecodable-field sentinel: a protocol error is never answered, so all the
// session does with one it cannot read is drop it, or give up the attempt
// during the handshake. A code this build does not declare is not a failure
// (decodeErrorCode).
func decodeErrorFrame(wire *relayv1.ProtocolError) (pairing.HubFrame, error) {
	code, codeErr := decodeErrorCode(wire.GetCode())

	accountID, accountErr := decodeUUID(wire.GetAccountId(), "account_id")
	attemptID, attemptErr := decodeUUID(wire.GetAttemptId(), "attempt_id")
	messageID, messageErr := decodeUUID(wire.GetMessageId(), "message_id")
	signerID, signerErr := decodeSignerID(wire.GetSignerId(), "signer_id")

	return frameOf(pairing.HubFrameError, func(f *pairing.HubFrame) {
		f.Error = &pairing.ProtocolError{
			Code: code,
			// Deliberately dropped rather than carried. The field is bytes an
			// untrusted Hub chose; everything this signer needs to act is the
			// code and the identifiers beside it, and a message that never
			// enters the process cannot later be logged by accident.
			Message:             "",
			ControlResourceID:   wire.GetControlResourceId(),
			AccountID:           ids.AccountID(accountID),
			AccountManifestHash: wire.GetAccountManifestHash(),
			// Absence is preserved: the Hub may refuse something that names no
			// epoch, and epoch zero is a real one.
			KeyEpoch:          reportedEpoch(wire),
			AttemptID:         ids.AttemptID(attemptID),
			MessageID:         ids.MessageID(messageID),
			SignerID:          signerID,
			SessionGeneration: wire.GetSessionGeneration(),
		}
	}), foldComplaints(codeErr, accountErr, attemptErr, messageErr, signerErr)
}

// reportedEpoch reads the optional epoch a Hub refusal carries. An omitted
// field stays absent: epoch zero is a real epoch, so a present zero would turn
// "the Hub said nothing about an epoch" into "the Hub named the first one".
func reportedEpoch(wire *relayv1.ProtocolError) *uint64 {
	if !wire.HasKeyEpoch() {
		return nil
	}

	return new(wire.GetKeyEpoch())
}

func decodeQuorum(raw [][]byte) ([]ids.SignerID, error) {
	quorum := make([]ids.SignerID, 0, len(raw))

	var complaint error

	for _, member := range raw {
		signerID, err := decodeSignerID(member, "quorum_signer_id")
		if err != nil && complaint == nil {
			complaint = err
		}

		quorum = append(quorum, signerID)
	}

	return quorum, complaint
}

// frameOf builds a tagged union member: the kind and the one pointer it names,
// with every other pointer left nil by construction.
func frameOf(kind pairing.HubFrameKind, set func(*pairing.HubFrame)) pairing.HubFrame {
	//nolint:exhaustruct_v5 // a tagged union: set fills the one arm the kind names.
	frame := pairing.HubFrame{Kind: kind}
	set(&frame)

	return frame
}

func controlFrame(control pairing.Control) pairing.HubFrame {
	return frameOf(pairing.HubFrameControl, func(f *pairing.HubFrame) { f.Control = &control })
}
