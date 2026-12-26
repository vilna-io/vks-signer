package hubclient

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/protocol"
	"github.com/vilna-io/vks-core/support"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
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
// and relay classes carry their own structure, while the control classes all
// become one Control differing only in which axes the contract gives them.
func decodeHubFrame(frame *relayv1.HubFrame) (pairing.HubFrame, error) {
	decoded, handled, err := decodeSessionFrame(frame)
	if handled {
		return decoded, err
	}

	decoded, handled, err = decodeBackupFrame(frame)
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

// decodeControlAnnouncement handles the control classes, and reads everything
// else as a frame this build does not know.
//
//nolint:exhaustive // the session classes are handled before this is reached; the default arm reads the rest as unknown.
func decodeControlAnnouncement(frame *relayv1.HubFrame) (pairing.HubFrame, error) {
	switch frame.WhichPayload() {
	case relayv1.HubFrame_VaultInvitation_case:
		return decodeVaultInvitation(frame.GetVaultInvitation())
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
		return decodeVaultRevisionFrame(frame)
	}
}

// decodeVaultInvitation reads an invitation to a vault version, first or
// later. Its manifest is held to the bound of every vault manifest a frame
// carries before anything hashes or decodes it; one past it is refused with
// its class and nothing else.
func decodeVaultInvitation(wire *relayv1.VaultInvitation) (pairing.HubFrame, error) {
	manifest, err := boundedArtifact(wire.GetManifestCanonical(), vault.MaxManifestCanonicalBytes, "manifest_canonical")
	if err != nil {
		return refusedControl(pairing.ControlVaultInvitation), err
	}

	//nolint:exhaustruct_v5 // an invitation carries the vault manifest and no correlation axis at all.
	return controlFrame(pairing.Control{Class: pairing.ControlVaultInvitation, Canonical: manifest}), nil
}

// decodeVaultRevisionFrame handles the three control classes about later vault
// versions, and reads everything else as a frame this build does not know.
//
//nolint:exhaustive // every other class is handled before this is reached; the default arm reads the rest as unknown.
func decodeVaultRevisionFrame(frame *relayv1.HubFrame) (pairing.HubFrame, error) {
	switch frame.WhichPayload() {
	case relayv1.HubFrame_VaultRevisionNotice_case:
		return decodeVaultRevisionNotice(frame.GetVaultRevisionNotice())
	case relayv1.HubFrame_VaultLineage_case:
		return decodeVaultLineage(frame.GetVaultLineage())
	case relayv1.HubFrame_OwnDecisions_case:
		return decodeOwnDecisions(frame.GetOwnDecisions())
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
//
// The manifest is held to its bound before anything decodes or hashes it. A
// manifest past it, or none at all, is refused with the announcement's
// correlation and without the manifest, so the refusal names the attempt and
// nothing half-read travels inland. A transfer's manifest names the base key
// epoch it starts from beside it; a key generation starts from no base, so a
// manifest at key epoch zero naming one is refused, and an absent base key
// epoch reads as zero. The proofs of a spent key epoch it lists are held to
// their count and to the bound of a signed acceptance, and a key generation,
// which spends no key epoch, lists none; proofs past either rule are refused
// with the correlation, and none of them travels inland.
func decodeAccountManifest(wire *relayv1.AccountManifest) (pairing.HubFrame, error) {
	accountID, accountErr := decodeUUID(wire.GetAccountId(), "account_id")
	attemptID, attemptErr := decodeUUID(wire.GetAttemptId(), "attempt_id")
	manifest, manifestErr := boundedArtifact(
		wire.GetManifestCanonical(), account.MaxManifestCanonicalBytes, "manifest_canonical")

	var baseErr error
	if wire.GetKeyEpoch() == 0 && wire.GetBaseKeyEpoch() != 0 {
		baseErr = undecodable("base_key_epoch names a base for a key generation")
	}

	proofs, proofsErr := decodeSpentEpochProofs(wire.GetSpentEpochProofs())
	if len(proofs) != 0 && wire.GetKeyEpoch() == 0 {
		proofs, proofsErr = nil, undecodable("spent_epoch_proofs listed for a key generation")
	}

	//nolint:exhaustruct_v5 // an account manifest announcement names no quorum and carries no acceptances.
	return controlFrame(pairing.Control{
		Class:            pairing.ControlAccountManifest,
		Canonical:        manifest,
		AccountID:        ids.AccountID(accountID),
		AttemptID:        ids.AttemptID(attemptID),
		KeyEpoch:         wire.GetKeyEpoch(),
		BaseKeyEpoch:     wire.GetBaseKeyEpoch(),
		SpentEpochProofs: proofs,
		StartsAtUnixMs:   wire.GetStartsAtUnixMs(),
		DeadlineUnixMs:   wire.GetAttemptDeadlineUnixMs(),
	}), foldComplaints(accountErr, attemptErr, manifestErr, baseErr, proofsErr)
}

// decodeSpentEpochProofs reads the proofs of a spent key epoch a transfer
// frame lists: at most one per holder of a version, each within the bound of
// a signed acceptance the node stores. An empty list reads as none.
func decodeSpentEpochProofs(listed []*relayv1.CertificateAcceptance) ([]pairing.SignedArtifact, error) {
	if len(listed) == 0 {
		return nil, nil
	}

	return decodeBackupArtifacts(listed, 0, account.MaxSpentEpochProofs, account.MaxAcceptanceBytes,
		"spent_epoch_proofs")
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

// decodeActivationRequest reads the request of a self-test for one quorum.
// The challenge is held to its bound before anything decodes or hashes it: a
// challenge past it is a refused frame carrying nothing but its class, so
// nothing half-read travels inland.
func decodeActivationRequest(wire *relayv1.ActivationRequest) (pairing.HubFrame, error) {
	if len(wire.GetChallengeCanonical()) > account.MaxActivationChallengeCanonicalBytes {
		return refusedControl(pairing.ControlActivationRequest), undecodable(
			"challenge_canonical must be at most %d bytes", account.MaxActivationChallengeCanonicalBytes)
	}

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
	// the field decoders below report the unmappable one, and inside a frame
	// of a known class the complaint is about that frame alone.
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

// The vault revision frames are read whole or not at all. Every count and
// every length is checked against its bound before anything proportional to
// it is allocated, and long before anything is hashed or verified; a frame
// that breaks one bound carries nothing inland but its class, so the session
// drops it as it drops any undecodable control. A complaint names the field
// and the bound, never the bytes or the numbers the Hub sent.

// decodeVaultRevisionNotice reads the Hub's statement of where a proposed
// version stands. An outcome the frame does not set, or one a later contract
// added, reads as unknown and the notice stays decodable: what to make of it
// is the reaction's decision, and the reaction acts on nothing for it.
func decodeVaultRevisionNotice(wire *relayv1.VaultRevisionNotice) (pairing.HubFrame, error) {
	refused := refusedControl(pairing.ControlVaultRevisionNotice)

	manifest, err := boundedArtifact(wire.GetManifestCanonical(), vault.MaxManifestCanonicalBytes, "manifest_canonical")
	if err != nil {
		return refused, err
	}

	shape := noticeOutcome(wire)

	decisions, err := decodeSignedVaultDecisions(shape.decisions, shape.least, shape.most, "the notice's decisions")
	if err != nil {
		return refused, err
	}

	//nolint:exhaustruct_v5 // a notice carries its own arm and no correlation axis at all.
	return controlFrame(pairing.Control{
		Class: pairing.ControlVaultRevisionNotice,
		Notice: &pairing.VaultNotice{
			ManifestCanonical: manifest,
			Outcome:           shape.outcome,
			Decisions:         decisions,
		},
	}), nil
}

// noticeShape is what a notice's outcome says about the rest of it: the
// outcome's own word, the decisions the contract puts beside it and how many
// of them it allows.
type noticeShape struct {
	outcome     pairing.NoticeOutcome
	decisions   []*relayv1.SignedVaultDecision
	least, most int
}

// noticeOutcome reads a notice's outcome. An accepted version needs every
// participant's acceptance, so at least two; a rejection needs one; an expiry
// is short of at least one participant. The other outcomes carry none.
//
//nolint:exhaustive // an unset outcome and a later contract's are the default arm: unknown, with nothing beside it.
func noticeOutcome(wire *relayv1.VaultRevisionNotice) noticeShape {
	switch wire.WhichOutcome() {
	case relayv1.VaultRevisionNotice_AcceptedByAll_case:
		return noticeShape{
			outcome: pairing.NoticeOutcomeAcceptedByAll, decisions: wire.GetAcceptedByAll().GetAcceptances(),
			least: accessrule.MinParticipants, most: accessrule.MaxParticipants,
		}
	case relayv1.VaultRevisionNotice_Rejected_case:
		return noticeShape{
			outcome: pairing.NoticeOutcomeRejected, decisions: wire.GetRejected().GetRejections(),
			least: 1, most: accessrule.MaxParticipants,
		}
	case relayv1.VaultRevisionNotice_ExpiredIncomplete_case:
		return noticeShape{
			outcome: pairing.NoticeOutcomeExpiredIncomplete, decisions: wire.GetExpiredIncomplete().GetAcceptances(),
			least: 0, most: accessrule.MaxParticipants - 1,
		}
	case relayv1.VaultRevisionNotice_ClientStopped_case:
		return noticeShape{outcome: pairing.NoticeOutcomeClientStopped, decisions: nil, least: 0, most: 0}
	case relayv1.VaultRevisionNotice_Proposed_case:
		return noticeShape{outcome: pairing.NoticeOutcomeProposed, decisions: nil, least: 0, most: 0}
	default:
		return noticeShape{outcome: pairing.NoticeOutcomeUnknown, decisions: nil, least: 0, most: 0}
	}
}

// decodeVaultLineage reads every version of one vault, the first version
// first: at least one and at most a lineage's length, each with at most one
// decision per participant.
func decodeVaultLineage(wire *relayv1.VaultLineage) (pairing.HubFrame, error) {
	refused := refusedControl(pairing.ControlVaultLineage)

	vaultID, err := decodeVaultID(wire.GetVaultId())
	if err != nil {
		return refused, err
	}

	listed := wire.GetVersions()
	if len(listed) < 1 || len(listed) > artifacts.MaxLineageLength {
		return refused, undecodable("a vault lineage must carry between 1 and %d versions", artifacts.MaxLineageLength)
	}

	versions := make([]pairing.VaultVersionFrame, 0, len(listed))

	for _, version := range listed {
		decoded, versionErr := decodeVaultVersion(version)
		if versionErr != nil {
			return refused, versionErr
		}

		versions = append(versions, decoded)
	}

	//nolint:exhaustruct_v5 // a lineage carries its own arm and no correlation axis at all.
	return controlFrame(pairing.Control{
		Class:   pairing.ControlVaultLineage,
		Lineage: &pairing.VaultLineageFrame{VaultID: vaultID, Versions: versions},
	}), nil
}

// decodeVaultVersion reads one version and its participants' decisions.
func decodeVaultVersion(wire *relayv1.VaultVersion) (pairing.VaultVersionFrame, error) {
	manifest, err := boundedArtifact(wire.GetManifestCanonical(), vault.MaxManifestCanonicalBytes,
		"a lineage version's manifest_canonical")
	if err != nil {
		return pairing.VaultVersionFrame{}, err
	}

	acceptances, err := decodeSignedVaultDecisions(wire.GetAcceptances(), 0, accessrule.MaxParticipants,
		"a lineage version's acceptances")
	if err != nil {
		return pairing.VaultVersionFrame{}, err
	}

	return pairing.VaultVersionFrame{ManifestCanonical: manifest, Acceptances: acceptances}, nil
}

// decodeOwnDecisions reads the decisions the Hub holds as this signer's own
// for one vault. The recovery key announcements the frame may carry beside
// them are not read: nothing in this build acts on them.
func decodeOwnDecisions(wire *relayv1.OwnDecisions) (pairing.HubFrame, error) {
	refused := refusedControl(pairing.ControlOwnDecisions)

	vaultID, err := decodeVaultID(wire.GetVaultId())
	if err != nil {
		return refused, err
	}

	listed := wire.GetDecisions()
	if len(listed) > vault.MaxOwnDecisions {
		return refused, undecodable("an own-decision list must carry at most %d decisions", vault.MaxOwnDecisions)
	}

	decisions := make([]pairing.SignedArtifact, 0, len(listed))

	for _, decision := range listed {
		canonicalBytes, artifactErr := boundedArtifact(decision.GetAcceptanceCanonical(),
			vault.MaxDecisionCanonicalBytes, "an own decision's acceptance_canonical")
		if artifactErr != nil {
			return refused, artifactErr
		}

		signature, signatureErr := exactBytes(decision.GetIdentitySignature(), ed25519.SignatureSize,
			"an own decision's identity_signature")
		if signatureErr != nil {
			return refused, signatureErr
		}

		decisions = append(decisions, pairing.SignedArtifact{Canonical: canonicalBytes, IdentitySignature: signature})
	}

	//nolint:exhaustruct_v5 // an own-decision list carries its own arm and no correlation axis at all.
	return controlFrame(pairing.Control{
		Class:        pairing.ControlOwnDecisions,
		OwnDecisions: &pairing.OwnDecisionsFrame{VaultID: vaultID, Decisions: decisions},
	}), nil
}

// decodeSignedVaultDecisions reads a list of signed vault decisions whose
// count the contract bounds between least and most. Each one is a decision
// artifact, a signature and the identity key the Hub says signed it.
func decodeSignedVaultDecisions(
	listed []*relayv1.SignedVaultDecision, least, most int, field string,
) ([]pairing.SignedVaultDecision, error) {
	if len(listed) < least || len(listed) > most {
		return nil, undecodable("%s must number between %d and %d", field, least, most)
	}

	decisions := make([]pairing.SignedVaultDecision, 0, len(listed))

	for _, decision := range listed {
		canonicalBytes, err := boundedArtifact(decision.GetAcceptanceCanonical(), vault.MaxDecisionCanonicalBytes,
			field+": acceptance_canonical")
		if err != nil {
			return nil, err
		}

		signature, err := exactBytes(decision.GetIdentitySignature(), ed25519.SignatureSize,
			field+": identity_signature")
		if err != nil {
			return nil, err
		}

		key, err := exactBytes(decision.GetIdentityPublicKey(), ed25519.PublicKeySize, field+": identity_public_key")
		if err != nil {
			return nil, err
		}

		decisions = append(decisions, pairing.SignedVaultDecision{
			Acceptance:        pairing.SignedArtifact{Canonical: canonicalBytes, IdentitySignature: signature},
			IdentityPublicKey: key,
		})
	}

	return decisions, nil
}

// decodeVaultID reads the vault a frame names. The contract accepts sixteen
// zero bytes, which name no vault at all, and so does nothing here: an absent
// id, an id of another length and the nil id are all refused.
func decodeVaultID(raw []byte) (ids.VaultID, error) {
	value, err := uuid.FromBytes(raw)
	if err != nil || value == uuid.Nil {
		return ids.VaultID{}, undecodable("vault_id names no vault")
	}

	return ids.VaultID(value), nil
}

// boundedArtifact reads a required artifact field: present, and no longer
// than the node's bound for what it carries.
func boundedArtifact(raw []byte, most int, field string) ([]byte, error) {
	if len(raw) == 0 || len(raw) > most {
		return nil, undecodable("%s must be between 1 and %d bytes", field, most)
	}

	return raw, nil
}

// exactBytes reads a fixed-size field: a signature or a public key.
func exactBytes(raw []byte, size int, field string) ([]byte, error) {
	if len(raw) != size {
		return nil, undecodable("%s must be %d bytes", field, size)
	}

	return raw, nil
}

// refusedControl is what a refused vault frame decodes to: its class and
// nothing else, so the session can scope its answer and nothing half-read
// travels inland.
func refusedControl(class pairing.ControlClass) pairing.HubFrame {
	//nolint:exhaustruct_v5 // a refused frame keeps its class and carries no content at all.
	return controlFrame(pairing.Control{Class: class})
}

// The three backup round frames are read whole or not at all, like the vault
// revision frames: every count and every length is held to its bound before
// anything is kept, and a frame that breaks one carries nothing inland but its
// kind (refusedBackup). The artifacts inside are not decoded here: the backup
// rounds decode and verify them, each within the bound checked here first.

// decodeBackupFrame handles the three backup round classes, the two share
// restore frames -- the request for the node's part and the bundle a seat's
// new holder restores from -- and the inventory request for the copies the
// node holds of one account, reporting whether it recognized the payload at
// all.
//
//nolint:exhaustive // every other class is handled elsewhere; the default arm hands them on.
func decodeBackupFrame(frame *relayv1.HubFrame) (pairing.HubFrame, bool, error) {
	switch frame.WhichPayload() {
	case relayv1.HubFrame_BackupRoundStart_case:
		decoded, err := decodeBackupRoundStart(frame.GetBackupRoundStart())

		return decoded, true, err
	case relayv1.HubFrame_ShareBackups_case:
		decoded, err := decodeShareBackups(frame.GetShareBackups())

		return decoded, true, err
	case relayv1.HubFrame_BackupRoundResult_case:
		decoded, err := decodeBackupRoundResult(frame.GetBackupRoundResult())

		return decoded, true, err
	case relayv1.HubFrame_ShareRestoreRequest_case:
		decoded, err := decodeShareRestoreRequest(frame.GetShareRestoreRequest())

		return decoded, true, err
	case relayv1.HubFrame_ShareRestoreBundle_case:
		decoded, err := decodeShareRestoreBundle(frame.GetShareRestoreBundle())

		return decoded, true, err
	case relayv1.HubFrame_BackupInventoryRequest_case:
		decoded, err := decodeBackupInventoryRequest(frame.GetBackupInventoryRequest())

		return decoded, true, err
	default:
		var none pairing.HubFrame

		return none, false, nil
	}
}

// decodeBackupInventoryRequest reads the hub's request for the copies the
// node holds of one account: the vault and the account it names, neither of
// them the sixteen zero bytes.
func decodeBackupInventoryRequest(wire *relayv1.BackupInventoryRequest) (pairing.HubFrame, error) {
	vaultID, err := decodeVaultID(wire.GetVaultId())
	if err != nil {
		return refusedBackup(), err
	}

	accountID, err := uuid.FromBytes(wire.GetAccountId())
	if err != nil || accountID == uuid.Nil {
		return refusedBackup(), undecodable("account_id names no account")
	}

	//nolint:exhaustruct_v5 // an inventory request names its vault and account and nothing else.
	return backupFrame(pairing.BackupFrame{
		Class: pairing.BackupClassInventoryRequest, VaultID: vaultID, AccountID: ids.AccountID(accountID),
	}), nil
}

// decodeBackupRoundStart reads the start of a round: the account and round it
// names, the vault version's hash, two to five recovery key announcements and
// the account certificate, when the frame carries one.
func decodeBackupRoundStart(wire *relayv1.BackupRoundStart) (pairing.HubFrame, error) {
	accountID, roundID, err := decodeRoundIDs(wire.GetAccountId(), wire.GetRoundId())
	if err != nil {
		return refusedBackup(), err
	}

	keys, err := decodeBackupArtifacts(wire.GetRecoveryKeys(), accessrule.MinParticipants, accessrule.MaxParticipants,
		backup.MaxRecoveryKeyCanonicalBytes, "recovery_keys")
	if err != nil {
		return refusedBackup(), err
	}

	var certificate *pairing.CertificateFrame

	if wire.HasAccountCertificate() {
		certificate, err = decodeBackupCertificate(wire.GetAccountCertificate())
		if err != nil {
			return refusedBackup(), err
		}
	}

	//nolint:exhaustruct_v5 // a round start carries its keys and certificate and none of the other classes' lists.
	return backupFrame(pairing.BackupFrame{
		Class:        pairing.BackupClassRoundStart,
		AccountID:    accountID,
		RoundID:      roundID,
		VaultHash:    string(wire.GetVaultHash()),
		RecoveryKeys: keys,
		Certificate:  certificate,
	}), nil
}

// decodeShareBackups reads the copies of a round: one to five, each a signed
// share backup.
func decodeShareBackups(wire *relayv1.ShareBackups) (pairing.HubFrame, error) {
	accountID, roundID, err := decodeRoundIDs(wire.GetAccountId(), wire.GetRoundId())
	if err != nil {
		return refusedBackup(), err
	}

	copies, err := decodeBackupArtifacts(wire.GetBackups(), 1, accessrule.MaxParticipants,
		backup.MaxShareBackupCanonicalBytes, "backups")
	if err != nil {
		return refusedBackup(), err
	}

	//nolint:exhaustruct_v5 // a copy list carries its copies and none of the other classes' fields.
	return backupFrame(pairing.BackupFrame{
		Class:     pairing.BackupClassShareBackups,
		AccountID: accountID,
		RoundID:   roundID,
		VaultHash: string(wire.GetVaultHash()),
		Backups:   copies,
	}), nil
}

// decodeBackupRoundResult reads the result of a round: the vault, account and
// round it names, the two hashes it routes by, and two to five holders'
// attestations, each with the identity key the hub says signed it.
func decodeBackupRoundResult(wire *relayv1.BackupRoundResult) (pairing.HubFrame, error) {
	accountID, roundID, err := decodeRoundIDs(wire.GetAccountId(), wire.GetRoundId())
	if err != nil {
		return refusedBackup(), err
	}

	vaultID, err := decodeVaultID(wire.GetVaultId())
	if err != nil {
		return refusedBackup(), err
	}

	attestations, err := decodeBackupAttestations(wire.GetAttestations())
	if err != nil {
		return refusedBackup(), err
	}

	//nolint:exhaustruct_v5 // a result carries its routing hashes and attestations and none of the other lists.
	return backupFrame(pairing.BackupFrame{
		Class:        pairing.BackupClassRoundResult,
		AccountID:    accountID,
		RoundID:      roundID,
		VaultHash:    string(wire.GetVaultHash()),
		VaultID:      vaultID,
		KeySetHash:   string(wire.GetKeySetHash()),
		Attestations: attestations,
	}), nil
}

// decodeBackupAttestations reads the two to five holders' attestations of a
// result, each an attestation, a signature and the identity key the hub says
// signed it.
func decodeBackupAttestations(listed []*relayv1.SignedBackupAttestation) ([]pairing.SignedBackupAttestation, error) {
	if len(listed) < accessrule.MinParticipants || len(listed) > accessrule.MaxParticipants {
		return nil, undecodable("attestations must number between %d and %d",
			accessrule.MinParticipants, accessrule.MaxParticipants)
	}

	attestations := make([]pairing.SignedBackupAttestation, 0, len(listed))

	for _, attestation := range listed {
		canonicalBytes, err := boundedArtifact(attestation.GetCanonical(), backup.MaxAttestationCanonicalBytes,
			"an attestation's canonical")
		if err != nil {
			return nil, err
		}

		signature, err := exactBytes(attestation.GetIdentitySignature(), ed25519.SignatureSize,
			"an attestation's identity_signature")
		if err != nil {
			return nil, err
		}

		key, err := exactBytes(attestation.GetIdentityPublicKey(), ed25519.PublicKeySize,
			"an attestation's identity_public_key")
		if err != nil {
			return nil, err
		}

		attestations = append(attestations, pairing.SignedBackupAttestation{
			Canonical: canonicalBytes, IdentitySignature: signature, IdentityPublicKey: key,
		})
	}

	return attestations, nil
}

// The share restore frames are read whole or not at all, like the round
// frames, and nothing in them is decoded here beyond its bounds: the
// transfers decode and verify every artifact. Nothing past these bounds
// reaches them, and they bound nothing again, so these are the only bounds a
// restore frame meets before the node hashes, decodes or verifies it.

// decodeShareRestoreRequest reads a request for the node's part of a restore
// of one seat: the account and attempt it names, the account manifest, the
// seat, the hash of the copy it names, its deadline, whether the copy is to
// ride along, the account certificate when it carries one, and the proofs of
// a spent key epoch it lists.
func decodeShareRestoreRequest(wire *relayv1.ShareRestoreRequest) (pairing.HubFrame, error) {
	accountID, attemptID, err := decodeRestoreIDs(wire.GetAccountId(), wire.GetAttemptId())
	if err != nil {
		return refusedBackup(), err
	}

	manifest, err := boundedArtifact(wire.GetManifestCanonical(), account.MaxManifestCanonicalBytes,
		"manifest_canonical")
	if err != nil {
		return refusedBackup(), err
	}

	seat := wire.GetSeat()
	if artifacts.ValidateSeat(seat) != nil {
		return refusedBackup(), undecodable("seat names no seat")
	}

	backupHash := string(wire.GetBackupHash())
	if !wellFormedHash(backupHash) {
		return refusedBackup(), undecodable("backup_hash is not a hash")
	}

	if wire.GetAttemptDeadlineUnixMs() <= 0 {
		return refusedBackup(), undecodable("attempt_deadline_unix_ms names no deadline")
	}

	var certificate *pairing.CertificateFrame

	if wire.HasAccountCertificate() {
		certificate, err = decodeBackupCertificate(wire.GetAccountCertificate())
		if err != nil {
			return refusedBackup(), err
		}
	}

	proofs, err := decodeSpentEpochProofs(wire.GetSpentEpochProofs())
	if err != nil {
		return refusedBackup(), err
	}

	//nolint:exhaustruct_v5 // a restore request carries its request and none of the other classes' fields.
	return backupFrame(pairing.BackupFrame{
		Class:     pairing.BackupClassRestoreRequest,
		AccountID: accountID,
		Request: &pairing.RestoreRequest{
			AccountID:        accountID,
			AttemptID:        attemptID,
			Manifest:         manifest,
			Seat:             seat,
			BackupHash:       backupHash,
			DeadlineUnixMs:   wire.GetAttemptDeadlineUnixMs(),
			IncludeBackup:    wire.GetIncludeBackup(),
			Certificate:      certificate,
			SpentEpochProofs: proofs,
		},
	}), nil
}

// decodeShareRestoreBundle reads the bundle a seat's new holder restores the
// seat's share from: the account and attempt it names, the account manifest,
// the account certificate, one copy of the seat, one to
// transfer.MaxBundleParts issuers' parts, none carrying a copy of its own,
// the recovery key announcements of the copy's round, one per seat, and its
// deadline.
func decodeShareRestoreBundle(wire *relayv1.ShareRestoreBundle) (pairing.HubFrame, error) {
	accountID, attemptID, err := decodeRestoreIDs(wire.GetAccountId(), wire.GetAttemptId())
	if err != nil {
		return refusedBackup(), err
	}

	manifest, err := boundedArtifact(wire.GetManifestCanonical(), account.MaxManifestCanonicalBytes,
		"manifest_canonical")
	if err != nil {
		return refusedBackup(), err
	}

	if !wire.HasAccountCertificate() {
		return refusedBackup(), undecodable("a restore bundle carries no account_certificate")
	}

	certificate, err := decodeBackupCertificate(wire.GetAccountCertificate())
	if err != nil {
		return refusedBackup(), err
	}

	if !wire.HasBackup() {
		return refusedBackup(), undecodable("a restore bundle carries no backup")
	}

	copies, err := decodeBackupArtifacts([]*relayv1.ShareBackup{wire.GetBackup()}, 1, 1,
		backup.MaxShareBackupCanonicalBytes, "backup")
	if err != nil {
		return refusedBackup(), err
	}

	parts, err := decodeBundleParts(wire.GetParts())
	if err != nil {
		return refusedBackup(), err
	}

	keys, err := decodeBackupArtifacts(wire.GetRecoveryKeys(), accessrule.MinParticipants, accessrule.MaxParticipants,
		backup.MaxRecoveryKeyCanonicalBytes, "recovery_keys")
	if err != nil {
		return refusedBackup(), err
	}

	if wire.GetAttemptDeadlineUnixMs() <= 0 {
		return refusedBackup(), undecodable("attempt_deadline_unix_ms names no deadline")
	}

	//nolint:exhaustruct_v5 // a restore bundle carries its bundle and none of the other classes' fields.
	return backupFrame(pairing.BackupFrame{
		Class:     pairing.BackupClassRestoreBundle,
		AccountID: accountID,
		Bundle: &pairing.RestoreBundle{
			AccountID:      accountID,
			AttemptID:      attemptID,
			Manifest:       manifest,
			Certificate:    *certificate,
			Backup:         copies[0],
			Parts:          parts,
			RecoveryKeys:   keys,
			DeadlineUnixMs: wire.GetAttemptDeadlineUnixMs(),
		},
	}), nil
}

// decodeBundleParts reads the parts of a bundle: one to
// transfer.MaxBundleParts signed parts, none carrying a copy, since the
// bundle carries the one copy the parts are used with.
func decodeBundleParts(listed []*relayv1.ShareRestorePart) ([]pairing.SignedArtifact, error) {
	for _, part := range listed {
		if part.HasBackup() {
			return nil, undecodable("a part inside a restore bundle carries a backup")
		}
	}

	return decodeBackupArtifacts(listed, 1, transfer.MaxBundleParts, transfer.MaxRestorePartCanonicalBytes, "parts")
}

// decodeRestoreIDs reads the account and attempt a restore frame names,
// refusing the sixteen zero bytes that name neither.
func decodeRestoreIDs(rawAccount, rawAttempt []byte) (ids.AccountID, ids.AttemptID, error) {
	accountID, err := uuid.FromBytes(rawAccount)
	if err != nil || accountID == uuid.Nil {
		return ids.AccountID{}, ids.AttemptID{}, undecodable("account_id names no account")
	}

	attemptID, err := uuid.FromBytes(rawAttempt)
	if err != nil || attemptID == uuid.Nil {
		return ids.AccountID{}, ids.AttemptID{}, undecodable("attempt_id names no attempt")
	}

	return ids.AccountID(accountID), ids.AttemptID(attemptID), nil
}

// wellFormedHash reports whether value is a hash as the artifacts write one:
// sha256: and 64 lowercase hex digits.
func wellFormedHash(value string) bool {
	digest, prefixed := strings.CutPrefix(value, "sha256:")
	if !prefixed || len(digest) != hex.EncodedLen(sha256.Size) || strings.ToLower(digest) != digest {
		return false
	}

	_, err := hex.DecodeString(digest)

	return err == nil
}

// signedBackupArtifact is the shape the contract gives every signed backup
// artifact a frame lists: the canonical bytes and the identity signature.
type signedBackupArtifact interface {
	GetCanonical() []byte
	GetIdentitySignature() []byte
}

// decodeBackupArtifacts reads a list of signed artifacts whose count the
// contract bounds between least and most and whose canonical bytes the node
// bounds by most bytes.
func decodeBackupArtifacts[T signedBackupArtifact](
	listed []T, least, most, maxBytes int, field string,
) ([]pairing.SignedArtifact, error) {
	if len(listed) < least || len(listed) > most {
		return nil, undecodable("%s must number between %d and %d", field, least, most)
	}

	decoded := make([]pairing.SignedArtifact, 0, len(listed))

	for _, listedArtifact := range listed {
		canonicalBytes, err := boundedArtifact(listedArtifact.GetCanonical(), maxBytes, field+": canonical")
		if err != nil {
			return nil, err
		}

		signature, err := exactBytes(listedArtifact.GetIdentitySignature(), ed25519.SignatureSize,
			field+": identity_signature")
		if err != nil {
			return nil, err
		}

		decoded = append(decoded, pairing.SignedArtifact{Canonical: canonicalBytes, IdentitySignature: signature})
	}

	return decoded, nil
}

// decodeBackupCertificate reads the account certificate a round start
// carries: its canonical bytes and at most one acceptance per participant.
func decodeBackupCertificate(wire *relayv1.AccountCertificate) (*pairing.CertificateFrame, error) {
	if len(wire.GetCertificateCanonical()) == 0 {
		return nil, undecodable("account_certificate carries no certificate")
	}

	acceptances, err := decodeBackupArtifacts(wire.GetAcceptances(), 0, accessrule.MaxParticipants,
		maxFrameBytes, "account_certificate.acceptances")
	if err != nil {
		return nil, err
	}

	return &pairing.CertificateFrame{Canonical: wire.GetCertificateCanonical(), Acceptances: acceptances}, nil
}

// decodeRoundIDs reads the account and round a backup frame names. The
// contract accepts sixteen zero bytes, which name nothing, and so does
// nothing here.
func decodeRoundIDs(rawAccount, rawRound []byte) (ids.AccountID, ids.RoundID, error) {
	accountID, err := uuid.FromBytes(rawAccount)
	if err != nil || accountID == uuid.Nil {
		return ids.AccountID{}, ids.RoundID{}, undecodable("account_id names no account")
	}

	round, err := uuid.FromBytes(rawRound)
	if err != nil || round == uuid.Nil {
		return ids.AccountID{}, ids.RoundID{}, undecodable("round_id names no round")
	}

	return ids.AccountID(accountID), ids.RoundID(round), nil
}

// backupFrame is a decoded backup frame as the tagged union carries it.
func backupFrame(frame pairing.BackupFrame) pairing.HubFrame {
	return frameOf(pairing.HubFrameBackup, func(f *pairing.HubFrame) { f.Backup = &frame })
}

// refusedBackup is what a refused backup frame decodes to: its kind and
// nothing else, so nothing half-read travels inland.
func refusedBackup() pairing.HubFrame {
	//nolint:exhaustruct_v5 // a refused frame keeps its kind and carries no content at all.
	return pairing.HubFrame{Kind: pairing.HubFrameBackup}
}
