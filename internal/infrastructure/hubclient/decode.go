package hubclient

import (
	"crypto/ed25519"
	"errors"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/protocol"
	"github.com/vilna-io/vks-core/support"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"

	"github.com/vilna-io/vks-signer/internal/domain/account"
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

// decodeVaultRevisionFrame handles the two control classes about later vault
// versions, and reads everything else as a frame this build does not know.
//
//nolint:exhaustive // every other class is handled before this is reached; the default arm reads the rest as unknown.
func decodeVaultRevisionFrame(frame *relayv1.HubFrame) (pairing.HubFrame, error) {
	switch frame.WhichPayload() {
	case relayv1.HubFrame_VaultRevisionNotice_case:
		return decodeVaultRevisionNotice(frame.GetVaultRevisionNotice())
	case relayv1.HubFrame_VaultLineage_case:
		return decodeVaultLineage(frame.GetVaultLineage())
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
		wire.GetManifestCanonical(), transfer.MaxManifestCanonicalBytes, "manifest_canonical")

	var baseErr error
	if wire.GetKeyEpoch() == 0 && wire.GetBaseKeyEpoch() != 0 {
		baseErr = undecodable("base_key_epoch names a base for a key generation")
	}

	proofs, proofsErr := decodeSpentEpochProofs(wire.GetSpentEpochProofs())
	if len(proofs) != 0 && wire.GetKeyEpoch() == 0 {
		proofs, proofsErr = nil, undecodable("spent_epoch_proofs listed for a key generation")
	}

	quorum, quorumErr := decodeChangeQuorum(wire)

	//nolint:exhaustruct_v5 // an account manifest announcement carries no acceptances.
	return controlFrame(pairing.Control{
		Class:            pairing.ControlAccountManifest,
		Canonical:        manifest,
		QuorumSignerIDs:  quorum,
		AccountID:        ids.AccountID(accountID),
		AttemptID:        ids.AttemptID(attemptID),
		KeyEpoch:         wire.GetKeyEpoch(),
		BaseKeyEpoch:     wire.GetBaseKeyEpoch(),
		SpentEpochProofs: proofs,
		StartsAtUnixMs:   wire.GetStartsAtUnixMs(),
		DeadlineUnixMs:   wire.GetAttemptDeadlineUnixMs(),
	}), foldComplaints(accountErr, attemptErr, manifestErr, baseErr, proofsErr, quorumErr)
}

// decodeChangeQuorum reads the set T a change of access is run by, in the
// hub's order: the reaction checks the order and the set against the node's
// own records, and nothing here derives or changes it. A key generation is run
// by every holder and names no T, so a manifest at key epoch zero naming one
// is refused, and a manifest above it naming none is refused too.
func decodeChangeQuorum(wire *relayv1.AccountManifest) ([]ids.SignerID, error) {
	listed := wire.GetQuorumSignerIds()

	switch {
	case len(listed) != 0 && wire.GetKeyEpoch() == 0:
		return nil, undecodable("quorum_signer_ids listed for a key generation")
	case len(listed) == 0 && wire.GetKeyEpoch() != 0:
		return nil, undecodable("quorum_signer_ids missing for a change of access")
	case len(listed) == 0:
		return nil, nil
	default:
		return decodeQuorum(listed)
	}
}

// decodeSpentEpochProofs reads the proofs of a spent key epoch a transfer
// frame lists: at most one per holder of a version, each within the bound of
// a signed acceptance the node stores. An empty list reads as none.
func decodeSpentEpochProofs(listed []*relayv1.CertificateAcceptance) ([]pairing.SignedArtifact, error) {
	if len(listed) == 0 {
		return nil, nil
	}

	return decodeSignedArtifacts(listed, transfer.MaxSpentEpochProofs, account.MaxAcceptanceBytes,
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
// re-encoding of them. The statement carries no reason: the failure code the
// account is closed under is the node's own.
func decodeAccountClosed(wire *relayv1.AccountClosed) (pairing.HubFrame, error) {
	accountID, accountErr := decodeUUID(wire.GetAccountId(), "account_id")

	//nolint:exhaustruct_v5 // a closure names an account and no artifact, attempt, epoch or window.
	return controlFrame(pairing.Control{
		Class:               pairing.ControlAccountClosed,
		AccountID:           ids.AccountID(accountID),
		AccountManifestHash: string(wire.GetAccountManifestHash()),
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

	attemptID, attemptErr := decodeUUID(wire.GetAttemptId(), "attempt_id")
	messageID, messageErr := decodeUUID(wire.GetMessageId(), "message_id")

	return frameOf(pairing.HubFrameError, func(f *pairing.HubFrame) {
		f.Error = &pairing.ProtocolError{
			Code: code,
			// Deliberately dropped rather than carried. The field is bytes an
			// untrusted Hub chose; everything this signer needs is the code
			// and the identifiers beside it, and a message that never enters
			// the process cannot later be logged by accident.
			Message:   "",
			AttemptID: ids.AttemptID(attemptID),
			MessageID: ids.MessageID(messageID),
			// Absence is preserved: generation zero is a real generation.
			SessionGeneration: reportedGeneration(wire),
		}
	}), foldComplaints(codeErr, attemptErr, messageErr)
}

// reportedGeneration reads the optional session generation a hub error
// carries; an omitted field stays absent.
func reportedGeneration(wire *relayv1.ProtocolError) *uint64 {
	if !wire.HasSessionGeneration() {
		return nil
	}

	return new(wire.GetSessionGeneration())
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

// signedArtifact is the shape the contract gives a signed artifact a frame
// lists: the canonical bytes and the identity signature.
type signedArtifact interface {
	GetCanonical() []byte
	GetIdentitySignature() []byte
}

// decodeSignedArtifacts reads a list of signed artifacts whose count the
// contract bounds by most and whose canonical bytes the node bounds by
// maxBytes.
func decodeSignedArtifacts[T signedArtifact](
	listed []T, most, maxBytes int, field string,
) ([]pairing.SignedArtifact, error) {
	if len(listed) > most {
		return nil, undecodable("%s must number between 0 and %d", field, most)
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
