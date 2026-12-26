package hubclient

import (
	"buf.build/go/protovalidate"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/vilna-io/vks-core/protocol"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// This file is the whole reason this package exists: the generated V1
// vocabulary meets the product's own here and nowhere else. Both directions
// are total -- every frame class the contract declares is mapped -- because a
// class silently missing from a mapping is a frame the session would refuse at
// runtime for a reason no test names.

// encodeSignerFrame renders one outbound frame in the wire vocabulary.
//
// backends is every MPC backend this build reports, and only the hello carries
// them: unsigned diagnostic data the Hub records per signer, travelling from
// the crypto backend through this one mapping so no layer above ever derives
// it a second time.
func encodeSignerFrame(
	frame pairing.SignerFrame, backends []pairing.BackendDescriptor,
) (*relayv1.SignerFrame, error) {
	// A follower is sent as a frame of its own, split off by the session
	// before encoding; one that reaches here would be dropped unsent.
	if frame.Follow != nil {
		return nil, unmappable("outbound frame still carries the frame that follows it")
	}

	return encodeFrameOfKind(frame, backends)
}

// encodeFrameOfKind renders one outbound frame that carries no follower by
// the arm its kind names.
func encodeFrameOfKind(
	frame pairing.SignerFrame, backends []pairing.BackendDescriptor,
) (*relayv1.SignerFrame, error) {
	switch frame.Kind {
	case pairing.SignerFrameHello:
		return encodeHello(frame.Hello, backends)
	case pairing.SignerFrameHeartbeat:
		return encodeHeartbeatFrame(frame.Heartbeat)
	case pairing.SignerFrameResponse:
		return encodeResponse(frame.Response)
	case pairing.SignerFrameEnvelope:
		return encodeEnvelopeFrame(frame.Envelope)
	case pairing.SignerFrameRelayAccepted:
		return encodeRelayAccepted(frame.RelayAccepted)
	case pairing.SignerFrameDirectoryRequest, pairing.SignerFrameVaultLineageRequest,
		pairing.SignerFrameVaultConflictReport, pairing.SignerFrameRecoveryKeyAnnouncement,
		pairing.SignerFrameShareBackup, pairing.SignerFrameBackupAttestation,
		pairing.SignerFrameShareRestorePart, pairing.SignerFrameShareRestoreAttestation,
		pairing.SignerFrameBackupInventory:
		return encodeBeyondSession(frame)
	case pairing.SignerFrameError:
		return encodeErrorFrame(frame.Error)
	case pairing.SignerFrameUnknown, "":
		return nil, unmappable("outbound frame has no class")
	default:
		return nil, unmappable("outbound frame class %q is not in the relay contract", frame.Kind)
	}
}

func encodeHello(
	hello *pairing.SignerHello, backends []pairing.BackendDescriptor,
) (*relayv1.SignerFrame, error) {
	if hello == nil {
		return nil, unmappable("hello frame carries no hello")
	}

	announced := completeDescriptors(backends)
	if len(announced) == 0 {
		// A hello announcing no backend at all is one the Hub answers with
		// UNSUPPORTED_PROTOCOL, because it cannot place this signer in any
		// account: relay 0.3.0 made the array the only report there is. This
		// build has nothing to say and nothing to do, so it says so here,
		// loudly and locally, rather than learning it from a peer one round
		// trip later.
		return nil, unmappable("this build announces no usable MPC backend")
	}

	wire := relayv1.SignerHello_builder{
		SignerId:          encodeUUID(hello.SignerID.UUID()),
		HubId:             encodeUUID(hello.HubID.UUID()),
		HubNonce:          hello.HubNonce,
		SessionGeneration: new(hello.SessionGeneration),
		SentAtUnixMs:      new(hello.SentAtUnixMs),
		ProtocolVersion:   new(uint64(hello.ProtocolVersion)),
		IdentitySignature: hello.IdentitySignature,
		ReleaseVersion:    new(hello.Release.String()),
		// In the order they were signed: the Hub verifies the signature
		// over exactly this sequence.
		Capabilities: pairing.CapabilityNames(hello.Capabilities),
	}.Build()

	wire.SetBackendDescriptors(announced)

	// The name travels the same way and is omitted on the same principle: an
	// absent field says "nothing new to say" and the Hub keeps the name its
	// catalogue already holds, while a present empty one would be a name it
	// has to judge and refuse. A signer with no name is a signer that has not
	// been paired yet, so a deployment never reaches this branch.
	if hello.Name != "" {
		wire.SetName(hello.Name)
	}

	frame := &relayv1.SignerFrame{}
	frame.SetSignerHello(wire)

	return frame, nil
}

// completeDescriptors renders every backend this build reports in full, and
// drops the ones it cannot report in full.
//
// The Hub REPLACES what it holds for this signer with the whole array on every
// hello -- it does not merge -- so a half-filled entry would not sit harmlessly
// beside the good ones: it would be stored as a backend, and an account whose
// address format matched its empty suite would be created against a signer
// that cannot run it. Dropping it is the conservative half of the same rule
// that made the field repeated.
func completeDescriptors(backends []pairing.BackendDescriptor) []*relayv1.SignerBackendDescriptor {
	announced := make([]*relayv1.SignerBackendDescriptor, 0, len(backends))

	for _, backend := range backends {
		if !backend.Complete() {
			continue
		}

		announced = append(announced, relayv1.SignerBackendDescriptor_builder{
			Suite:   new(string(backend.Suite)),
			Curve:   new(string(backend.Curve)),
			Backend: new(backend.Backend),
			Version: new(backend.Version),
		}.Build())
	}

	return announced
}

func encodeHeartbeatFrame(beat *pairing.Heartbeat) (*relayv1.SignerFrame, error) {
	if beat == nil {
		return nil, unmappable("heartbeat frame carries no heartbeat")
	}

	frame := &relayv1.SignerFrame{}
	frame.SetHeartbeat(encodeHeartbeat(*beat))

	return frame, nil
}

func encodeHeartbeat(beat pairing.Heartbeat) *relayv1.Heartbeat {
	return relayv1.Heartbeat_builder{
		SignerId:          encodeUUID(beat.SignerID.UUID()),
		SessionGeneration: new(beat.SessionGeneration),
		SentAtUnixMs:      new(beat.SentAtUnixMs),
	}.Build()
}

// encodeResponse maps the six committed control answers. The artifact bytes
// travel exactly as stored: nothing here re-encodes or re-signs them.
func encodeResponse(response *pairing.ControlResponse) (*relayv1.SignerFrame, error) {
	if response == nil {
		return nil, unmappable("response frame carries no response")
	}

	frame := &relayv1.SignerFrame{}

	switch response.Class {
	case pairing.ResponseVaultAcceptance:
		frame.SetVaultAcceptance(relayv1.VaultAcceptance_builder{
			AcceptanceCanonical: response.Artifact.Canonical,
			IdentitySignature:   response.Artifact.IdentitySignature,
		}.Build())
	case pairing.ResponseKeyAttestation:
		frame.SetKeyAttestation(relayv1.KeyAttestation_builder{
			Canonical: response.Artifact.Canonical, IdentitySignature: response.Artifact.IdentitySignature,
		}.Build())
	case pairing.ResponseActivationAttestation:
		frame.SetActivationAttestation(relayv1.ActivationAttestation_builder{
			Canonical: response.Artifact.Canonical, IdentitySignature: response.Artifact.IdentitySignature,
			QuorumSignature: response.QuorumSignature,
		}.Build())
	case pairing.ResponseCertificateAcceptance:
		frame.SetCertificateAcceptance(relayv1.CertificateAcceptance_builder{
			Canonical: response.Artifact.Canonical, IdentitySignature: response.Artifact.IdentitySignature,
		}.Build())
	case pairing.ResponseTransactionApproval:
		frame.SetTransactionApproval(relayv1.TransactionApproval_builder{
			Canonical: response.Artifact.Canonical, IdentitySignature: response.Artifact.IdentitySignature,
		}.Build())
	case pairing.ResponseTransactionResult:
		frame.SetTransactionResult(relayv1.TransactionResult_builder{Canonical: response.Artifact.Canonical}.Build())
	default:
		return nil, unmappable("response class %q is not in the relay contract", response.Class)
	}

	return frame, nil
}

func encodeEnvelopeFrame(value *pairing.Envelope) (*relayv1.SignerFrame, error) {
	if value == nil {
		return nil, unmappable("envelope frame carries no envelope")
	}

	frame := &relayv1.SignerFrame{}
	frame.SetMpcRelay(encodeEnvelope(*value))

	return frame, nil
}

func encodeEnvelope(value pairing.Envelope) *relayv1.RelayEnvelope {
	return relayv1.RelayEnvelope_builder{
		HeaderCanonical:     value.HeaderCanonical,
		Encapsulation:       value.Encapsulation,
		Ciphertext:          value.Ciphertext,
		SenderSignature:     value.SenderSignature,
		ProtocolVersion:     new(uint64(value.ProtocolVersion)),
		MessageId:           encodeUUID(value.MessageID.UUID()),
		AccountId:           encodeUUID(value.AccountID.UUID()),
		AccountManifestHash: value.AccountManifestHash,
		KeyEpoch:            new(value.KeyEpoch),
		AttemptId:           encodeUUID(value.AttemptID.UUID()),
		Suite:               new(string(value.Suite)),
		SenderSignerId:      encodeUUID(value.SenderSignerID.UUID()),
		RecipientSignerId:   encodeUUID(value.RecipientSignerID.UUID()),
		Round:               new(value.Round),
		Sequence:            new(value.Sequence),
		IssuedAtUnixMs:      new(value.IssuedAtUnixMs),
		ExpiresAtUnixMs:     new(value.ExpiresAtUnixMs),
	}.Build()
}

func encodeRelayAccepted(receipt *pairing.RelayReceipt) (*relayv1.SignerFrame, error) {
	if receipt == nil {
		return nil, unmappable("relay-accepted frame carries no receipt")
	}

	frame := &relayv1.SignerFrame{}
	frame.SetRelayAccepted(relayv1.RelayAccepted_builder{
		MessageId: encodeUUID(receipt.MessageID.UUID()),
		AttemptId: encodeUUID(receipt.AttemptID.UUID()),
	}.Build())

	return frame, nil
}

func encodeErrorFrame(value *pairing.ProtocolError) (*relayv1.SignerFrame, error) {
	if value == nil {
		return nil, unmappable("error frame carries no error")
	}

	frame := &relayv1.SignerFrame{}
	frame.SetProtocolError(relayv1.ProtocolError_builder{
		Code:                encodeErrorCode(value.Code),
		Message:             new(value.Message),
		ControlResourceId:   value.ControlResourceID,
		AccountId:           encodeUUID(value.AccountID.UUID()),
		AccountManifestHash: value.AccountManifestHash,
		// Passed through as the pointer it is: the field is optional on the
		// wire, and an absent epoch must stay absent rather than become a
		// present zero, which is a real epoch.
		KeyEpoch:          value.KeyEpoch,
		AttemptId:         encodeUUID(value.AttemptID.UUID()),
		MessageId:         encodeUUID(value.MessageID.UUID()),
		SignerId:          encodeUUID(value.SignerID.UUID()),
		SessionGeneration: new(value.SessionGeneration),
	}.Build())

	return frame, nil
}

// encodeUUID renders an identifier, or nothing at all for the zero value: the
// contract spells an unknown axis as an empty field, and a zero identifier is
// the product vocabulary's only way of saying the same thing.
func encodeUUID(value uuid.UUID) []byte {
	if value == uuid.Nil {
		return nil
	}

	return value[:]
}

// unmappable reports a frame outside the relay contract, always through the
// domain's own sentinel. Outbound, it refuses a frame this process built
// wrong before it reaches the wire. Inbound, a field decoder's unmappable
// complaint is always re-reported as undecodable by the frame that carries it.
// undecodable reports a payload that did not decode inside a frame class this
// contract DOES declare: the caller keeps the frame's class and refuses that
// one frame, and the session goes on.
//
// The cause is formatted into the message rather than wrapped on purpose:
// wrapping would carry ErrUnmappableFrame out of a complaint that is explicitly
// not one.
func undecodable(format string, args ...any) error {
	return werr.Wrapf(pairing.ErrUndecodableFrame, format, args...)
}

func unmappable(format string, args ...any) error {
	return werr.Wrapf(pairing.ErrUnmappableFrame, format, args...)
}

// decodeUUID reads an identifier, treating an empty field as the zero value.
// A field of the wrong length is refused rather than padded: an identifier the
// Hub could not encode is not an identifier this signer may guess at.
func decodeUUID(raw []byte, field string) (uuid.UUID, error) {
	if len(raw) == 0 {
		return uuid.Nil, nil
	}

	value, err := uuid.FromBytes(raw)
	if err != nil {
		return uuid.Nil, unmappable("decoding %s: %s", field, err)
	}

	return value, nil
}

func decodeSignerID(raw []byte, field string) (ids.SignerID, error) {
	value, err := decodeUUID(raw, field)

	return ids.SignerID(value), err
}

func decodeProtocolVersion(raw uint64) protocol.SignerProtocolVersion {
	return protocol.SignerProtocolVersion(raw)
}

func encodeDirectoryRequest(request *pairing.SignerDirectoryRequest) (*relayv1.SignerFrame, error) {
	if request == nil {
		return nil, unmappable("directory request has no request")
	}
	requestID := request.RequestID.UUID()
	wire := relayv1.SignerBundleRequest_builder{
		SignerIds: encodeSignerIDs(request.SignerIDs),
		RequestId: requestID[:],
	}.Build()
	if protovalidate.Validate(wire) != nil {
		return nil, unmappable("directory request has invalid correlation or participants")
	}
	frame := &relayv1.SignerFrame{}
	frame.SetSignerBundleRequest(wire)

	return frame, nil
}

// encodeBeyondSession renders the frames this signer sends about something
// other than the session and its controls: a directory lookup, a request for
// a vault's lineage, a conflict report, the three artifacts of its share
// backups, the two of a restore of a seat and the list of the copies it
// holds of an account.
//
//nolint:exhaustive // encodeSignerFrame hands this the nine kinds above and nothing else.
func encodeBeyondSession(frame pairing.SignerFrame) (*relayv1.SignerFrame, error) {
	switch frame.Kind {
	case pairing.SignerFrameBackupInventory:
		return encodeBackupInventory(frame.Inventory)
	case pairing.SignerFrameDirectoryRequest:
		return encodeDirectoryRequest(frame.DirectoryRequest)
	case pairing.SignerFrameVaultLineageRequest:
		return encodeLineageRequest(frame.LineageRequest)
	case pairing.SignerFrameVaultConflictReport:
		return encodeConflictReport(frame.ConflictReport)
	default:
		return encodeBackupArtifact(frame)
	}
}

// encodeBackupArtifact renders the three signed artifacts of the node's
// share backups -- the announcement of a recovery key, its own copy of a
// round and its attestation of a round's copies -- and the two of a restore
// of a seat: its part as an issuer, with the copy the part was made from
// beside it only when the frame attaches one, and its restore attestation.
// The bytes travel exactly as stored: nothing here re-encodes or re-signs
// them. A frame the contract would refuse is refused here instead.
//
//nolint:exhaustive // encodeSignerFrame hands this the five artifact kinds and nothing else.
func encodeBackupArtifact(frame pairing.SignerFrame) (*relayv1.SignerFrame, error) {
	if frame.Artifact == nil {
		return nil, unmappable("%s frame carries no artifact", frame.Kind)
	}

	canonicalBytes, signature := frame.Artifact.Canonical, frame.Artifact.IdentitySignature
	wire := &relayv1.SignerFrame{}

	switch frame.Kind {
	case pairing.SignerFrameRecoveryKeyAnnouncement:
		wire.SetRecoveryKeyAnnouncement(relayv1.RecoveryKeyAnnouncement_builder{
			Canonical: canonicalBytes, IdentitySignature: signature,
		}.Build())
	case pairing.SignerFrameShareBackup:
		wire.SetShareBackup(relayv1.ShareBackup_builder{
			Canonical: canonicalBytes, IdentitySignature: signature,
		}.Build())
	case pairing.SignerFrameShareRestorePart:
		var attached *relayv1.ShareBackup
		if frame.Attached != nil {
			attached = relayv1.ShareBackup_builder{
				Canonical: frame.Attached.Canonical, IdentitySignature: frame.Attached.IdentitySignature,
			}.Build()
		}

		wire.SetShareRestorePart(relayv1.ShareRestorePart_builder{
			Canonical: canonicalBytes, IdentitySignature: signature, Backup: attached,
		}.Build())
	case pairing.SignerFrameShareRestoreAttestation:
		wire.SetShareRestoreAttestation(relayv1.ShareRestoreAttestation_builder{
			Canonical: canonicalBytes, IdentitySignature: signature,
		}.Build())
	default:
		wire.SetBackupAttestation(relayv1.BackupAttestation_builder{
			Canonical: canonicalBytes, IdentitySignature: signature,
		}.Build())
	}

	if protovalidate.Validate(wire) != nil {
		return nil, unmappable("%s frame carries an artifact outside the relay contract", frame.Kind)
	}

	return wire, nil
}

// encodeBackupInventory renders the node's list of the copies it holds of
// one account: the vault and the account, and each copy by seat and hash in
// the order listed. A list the contract would refuse -- one naming no vault
// or account, more copies than one list carries, or a seat or hash outside
// the contract's rules -- is refused here rather than sent.
func encodeBackupInventory(list *pairing.InventoryList) (*relayv1.SignerFrame, error) {
	if list == nil || list.VaultID.IsZero() || list.AccountID.IsZero() {
		return nil, unmappable("backup inventory names no vault or account")
	}

	if len(list.Backups) > pairing.MaxInventoryEntries {
		return nil, unmappable("backup inventory lists more than %d copies", pairing.MaxInventoryEntries)
	}

	held := make([]*relayv1.HeldBackup, 0, len(list.Backups))
	for _, entry := range list.Backups {
		held = append(held, relayv1.HeldBackup_builder{
			Seat: new(entry.Seat), BackupHash: []byte(entry.BackupHash),
		}.Build())
	}

	vaultID, accountID := list.VaultID.UUID(), list.AccountID.UUID()
	inventory := relayv1.BackupInventory_builder{VaultId: vaultID[:], AccountId: accountID[:], Backups: held}.Build()

	if protovalidate.Validate(inventory) != nil {
		return nil, unmappable("backup inventory lists a copy outside the relay contract")
	}

	wire := &relayv1.SignerFrame{}
	wire.SetBackupInventory(inventory)

	return wire, nil
}

// encodeLineageRequest asks the Hub for one vault's lineage. A request naming
// no vault is refused here rather than sent: the contract would refuse it at
// the Hub, and it names nothing this signer could be answered about.
func encodeLineageRequest(request *pairing.VaultLineageRequest) (*relayv1.SignerFrame, error) {
	if request == nil || request.VaultID.IsZero() {
		return nil, unmappable("lineage request names no vault")
	}

	vaultID := request.VaultID.UUID()
	wire := relayv1.VaultLineageRequest_builder{VaultId: vaultID[:]}.Build()

	frame := &relayv1.SignerFrame{}
	frame.SetVaultLineageRequest(wire)

	return frame, nil
}

// encodeConflictReport carries two versions of one vault at the same depth,
// each with every signed decision as stored: nothing here re-encodes or
// re-signs them. A report the contract would refuse is refused here instead.
func encodeConflictReport(report *pairing.VaultConflictReport) (*relayv1.SignerFrame, error) {
	if report == nil {
		return nil, unmappable("conflict report carries no report")
	}

	wire := relayv1.VaultConflictReport_builder{
		OwnVersion:         encodeVaultVersion(report.Own),
		ConflictingVersion: encodeVaultVersion(report.Conflicting),
	}.Build()
	if protovalidate.Validate(wire) != nil {
		return nil, unmappable("conflict report carries an incomplete version")
	}

	frame := &relayv1.SignerFrame{}
	frame.SetVaultConflictReport(wire)

	return frame, nil
}

func encodeVaultVersion(version pairing.VaultVersionFrame) *relayv1.VaultVersion {
	acceptances := make([]*relayv1.SignedVaultDecision, 0, len(version.Acceptances))
	for _, decision := range version.Acceptances {
		acceptances = append(acceptances, relayv1.SignedVaultDecision_builder{
			AcceptanceCanonical: decision.Acceptance.Canonical,
			IdentitySignature:   decision.Acceptance.IdentitySignature,
			IdentityPublicKey:   decision.IdentityPublicKey,
		}.Build())
	}

	return relayv1.VaultVersion_builder{
		ManifestCanonical: version.ManifestCanonical,
		Acceptances:       acceptances,
	}.Build()
}
