package pairing

import (
	"github.com/google/uuid"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// HubFrameKind classifies one inbound Hub frame into the plane that handles
// it. The zero value is deliberately "unknown": a frame this signer cannot
// classify is the contract's unknown required frame, which closes the session
// rather than being ignored.
//
//lint:wire-enum discriminator of the protobuf Hub frame oneof: zero is the unknown required frame
type HubFrameKind uint8

// The inbound frame classes.
const (
	HubFrameUnknown HubFrameKind = iota
	HubFrameHello
	HubFrameHeartbeat
	HubFrameControl
	HubFrameEnvelope
	HubFrameRelayStored
	HubFrameError
	// HubFrameCeremonyAbort is the Hub's own statement that one ceremony
	// attempt is over. It travels the MPC lane rather than the control one
	// (route(), transport/announcementresponder): an abort must reach a run
	// that can hold the control strand for the whole of a multi-round
	// ceremony, and the MPC lane is the path already built to carry an
	// attempt-scoped instruction past that.
	HubFrameCeremonyAbort
	// HubFrameDirectoryActivity records a correlated reply already consumed by the adapter.
	HubFrameDirectoryActivity
)

// String names the kind for logs.
//
//nolint:exhaustive // the default arm is the unknown kind itself.
func (k HubFrameKind) String() string {
	switch k {
	case HubFrameHello:
		return "hello"
	case HubFrameHeartbeat:
		return "heartbeat"
	case HubFrameControl:
		return "control"
	case HubFrameEnvelope:
		return "envelope"
	case HubFrameRelayStored:
		return "relay_stored"
	case HubFrameError:
		return "error"
	case HubFrameCeremonyAbort:
		return "ceremony_abort"
	case HubFrameDirectoryActivity:
		return "directory_activity"
	default:
		return unknownName
	}
}

// HubFrame is one Hub-to-signer stream operation. Exactly one payload pointer
// is set, and Kind names which: a tagged union rather than an interface,
// because every consumer here switches on the tag and none of them dispatches
// through behaviour the payloads would have to share.
type HubFrame struct {
	Kind          HubFrameKind
	Hello         *HubHello
	Heartbeat     *Heartbeat
	Control       *Control
	Envelope      *Envelope
	RelayStored   *RelayReceipt
	Error         *ProtocolError
	CeremonyAbort *CeremonyAbort
}

// CeremonyAbort is the Hub's own statement that one ceremony attempt is over:
// expired, replaced by a re-mint, or closed by a reported failure. It carries
// no reason. The Hub states the fact; the reason this signer records locally
// about the attempt it ends is its own decision, not an invitation to read a
// field an untrusted peer chose (worker layer, Worker.Abort).
//
// The three fields are the same axes AccountClosed binds a closure to: the
// attempt the Hub names, and the account and manifest this signer is asked to
// check that attempt still belongs to before ending anything.
type CeremonyAbort struct {
	AttemptID           ids.AttemptID
	AccountID           ids.AccountID
	AccountManifestHash string
}

// ResponseClass names one signer control response. Each is the committed
// answer to the announcement it pairs with.
//
//lint:wire-enum discriminator of the protobuf control response oneof: zero is not a class
type ResponseClass uint8

// The six response classes of the control plane.
const (
	ResponseVaultAcceptance ResponseClass = iota + 1
	ResponseDKGAttestation
	ResponseActivationAttestation
	ResponseCertificateAcceptance
	ResponseTransactionApproval
	ResponseTransactionResult
)

// String names the class for logs.
func (c ResponseClass) String() string {
	switch c {
	case ResponseVaultAcceptance:
		return "vault_acceptance"
	case ResponseDKGAttestation:
		return "dkg_attestation"
	case ResponseActivationAttestation:
		return "activation_attestation"
	case ResponseCertificateAcceptance:
		return "certificate_acceptance"
	case ResponseTransactionApproval:
		return "transaction_approval"
	case ResponseTransactionResult:
		return "transaction_result"
	default:
		return unknownName
	}
}

// ResponseClasses lists every declared class for completeness tests.
func ResponseClasses() []ResponseClass {
	return []ResponseClass{
		ResponseVaultAcceptance,
		ResponseDKGAttestation,
		ResponseActivationAttestation,
		ResponseCertificateAcceptance,
		ResponseTransactionApproval,
		ResponseTransactionResult,
	}
}

// ControlResponse is one committed signer answer, sent back as the exact
// stored bytes. QuorumSignature is set only by the designated result party of
// an activation self-test; its absence everywhere else is expected.
type ControlResponse struct {
	Class           ResponseClass
	Artifact        SignedArtifact
	QuorumSignature []byte
}

// SignerFrameKind classifies one outbound frame.
//
//lint:wire-enum discriminator of the protobuf signer frame oneof: zero is the unknown frame
type SignerFrameKind uint8

// The outbound frame classes.
const (
	SignerFrameUnknown SignerFrameKind = iota
	SignerFrameHello
	SignerFrameHeartbeat
	SignerFrameResponse
	SignerFrameEnvelope
	SignerFrameRelayAccepted
	SignerFrameError
	SignerFrameDirectoryRequest
)

// String names the kind for logs.
//
//nolint:exhaustive // the default arm is the unknown kind itself.
func (k SignerFrameKind) String() string {
	switch k {
	case SignerFrameHello:
		return "hello"
	case SignerFrameHeartbeat:
		return "heartbeat"
	case SignerFrameResponse:
		return "response"
	case SignerFrameEnvelope:
		return "envelope"
	case SignerFrameRelayAccepted:
		return "relay_accepted"
	case SignerFrameError:
		return "error"
	case SignerFrameDirectoryRequest:
		return "directory_request"
	default:
		return unknownName
	}
}

// SignerFrame is one signer-to-Hub stream operation, the mirror of HubFrame.
type SignerFrame struct {
	Kind             SignerFrameKind
	Hello            *SignerHello
	Heartbeat        *Heartbeat
	Response         *ControlResponse
	Envelope         *Envelope
	RelayAccepted    *RelayReceipt
	Error            *ProtocolError
	DirectoryRequest *SignerDirectoryRequest
}

// SignerDirectoryRequest carries only correlation and crypto signer identities.
type SignerDirectoryRequest struct {
	RequestID uuid.UUID
	SignerIDs []ids.SignerID
}
