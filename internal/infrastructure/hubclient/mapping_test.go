//nolint:testpackage // round-trips the unexported frame codecs (decodeHubFrame, decodeHubHello, encodeSignerFrame, encodeErrorCode, decodeErrorCode and the name-status decoder).
package hubclient

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"maps"
	"reflect"
	"strings"
	"testing"
	"time"

	"buf.build/go/protovalidate"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/accessrule"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/envelope"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"
	"github.com/vilna-io/vks-core/support"
	relayv1 "github.com/vilna-io/vks-proto/vks/relay/v1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	signed "github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/testutil/relaytest"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// Both directions are total. A class silently missing from a mapping is a
// frame the session refuses at runtime for a reason no test names, so every
// class the contract declares is driven here.

// testBackends is one complete descriptor, for the cases that are not about
// the report itself.
func testBackends() []pairing.BackendDescriptor {
	return []pairing.BackendDescriptor{{
		Suite:   protocol.SuiteCBMPCEcdsaMPACv1,
		Curve:   protocol.CurveSecp256k1,
		Backend: "cb-mpc-go",
		Version: "cb-mpc/v0.0.0+cb-mpc-go/v0.0.0",
	}}
}

func TestEveryOutboundClassIsMapped(t *testing.T) {
	t.Parallel()

	signerID := ids.SignerID(uuid.New())
	artifact := pairing.SignedArtifact{Canonical: []byte("canonical"), IdentitySignature: []byte("signature")}
	// The backup artifacts are held to the contract before they are sent.
	backupArtifact := pairing.SignedArtifact{
		Canonical:         []byte("canonical"),
		IdentitySignature: bytes.Repeat([]byte{1}, 64),
	}

	cases := []struct {
		name  string
		frame pairing.SignerFrame
		// want is the payload case's own name: the generated case TYPE is
		// unexported, while its constants are not.
		want string
	}{
		{
			name: "hello",
			frame: pairing.SignerFrame{
				Kind: pairing.SignerFrameHello,
				Hello: &pairing.SignerHello{
					SignerID: signerID, SessionGeneration: 12, ProtocolVersion: protocol.SignerProtocolV2,
					IdentitySignature: []byte("sig"),
				},
			},
			want: relayv1.SignerFrame_SignerHello_case.String(),
		},
		{
			name: "heartbeat",
			frame: pairing.SignerFrame{
				Kind:      pairing.SignerFrameHeartbeat,
				Heartbeat: &pairing.Heartbeat{SignerID: signerID, SessionGeneration: 12, SentAtUnixMs: 5},
			},
			want: relayv1.SignerFrame_Heartbeat_case.String(),
		},
		{
			name: "manifest acceptance",
			frame: pairing.SignerFrame{
				Kind: pairing.SignerFrameResponse,
				Response: &pairing.ControlResponse{
					Class: pairing.ResponseVaultAcceptance, Artifact: artifact,
				},
			},
			want: relayv1.SignerFrame_VaultAcceptance_case.String(),
		},
		{
			name: "key attestation",
			frame: pairing.SignerFrame{
				Kind:     pairing.SignerFrameResponse,
				Response: &pairing.ControlResponse{Class: pairing.ResponseKeyAttestation, Artifact: artifact},
			},
			want: relayv1.SignerFrame_KeyAttestation_case.String(),
		},
		{
			name: "activation attestation",
			frame: pairing.SignerFrame{
				Kind: pairing.SignerFrameResponse,
				Response: &pairing.ControlResponse{
					Class: pairing.ResponseActivationAttestation, Artifact: artifact,
					QuorumSignature: []byte("quorum"),
				},
			},
			want: relayv1.SignerFrame_ActivationAttestation_case.String(),
		},
		{
			name: "certificate acceptance",
			frame: pairing.SignerFrame{
				Kind: pairing.SignerFrameResponse,
				Response: &pairing.ControlResponse{
					Class: pairing.ResponseCertificateAcceptance, Artifact: artifact,
				},
			},
			want: relayv1.SignerFrame_CertificateAcceptance_case.String(),
		},
		{
			name: "transaction approval",
			frame: pairing.SignerFrame{
				Kind: pairing.SignerFrameResponse,
				Response: &pairing.ControlResponse{
					Class: pairing.ResponseTransactionApproval, Artifact: artifact,
				},
			},
			want: relayv1.SignerFrame_TransactionApproval_case.String(),
		},
		{
			name: "transaction result",
			frame: pairing.SignerFrame{
				Kind:     pairing.SignerFrameResponse,
				Response: &pairing.ControlResponse{Class: pairing.ResponseTransactionResult, Artifact: artifact},
			},
			want: relayv1.SignerFrame_TransactionResult_case.String(),
		},
		{
			name: "envelope",
			frame: pairing.SignerFrame{
				Kind:     pairing.SignerFrameEnvelope,
				Envelope: &pairing.Envelope{Ciphertext: []byte("opaque"), Sequence: 3},
			},
			want: relayv1.SignerFrame_MpcRelay_case.String(),
		},
		{
			name: "relay accepted",
			frame: pairing.SignerFrame{
				Kind: pairing.SignerFrameRelayAccepted,
				RelayAccepted: &pairing.RelayReceipt{
					MessageID: ids.MessageID(uuid.New()),
					AttemptID: ids.AttemptID(uuid.New()),
				},
			},
			want: relayv1.SignerFrame_RelayAccepted_case.String(),
		},
		{
			name: "protocol error",
			frame: pairing.SignerFrame{
				Kind: pairing.SignerFrameError,
				Error: &pairing.ProtocolError{
					Code: pairing.ErrorControlOverload, Message: "full",
				},
			},
			want: relayv1.SignerFrame_ProtocolError_case.String(),
		},
		{
			name: "vault lineage request",
			frame: pairing.SignerFrame{
				Kind:           pairing.SignerFrameVaultLineageRequest,
				LineageRequest: &pairing.VaultLineageRequest{VaultID: ids.VaultID(uuid.New())},
			},
			want: relayv1.SignerFrame_VaultLineageRequest_case.String(),
		},
		{
			name: "vault conflict report",
			frame: pairing.SignerFrame{
				Kind: pairing.SignerFrameVaultConflictReport,
				ConflictReport: &pairing.VaultConflictReport{
					Own:         pairing.VaultVersionFrame{ManifestCanonical: []byte("own")},
					Conflicting: pairing.VaultVersionFrame{ManifestCanonical: []byte("other")},
				},
			},
			want: relayv1.SignerFrame_VaultConflictReport_case.String(),
		},
		{
			name:  "recovery key announcement",
			frame: pairing.SignerFrame{Kind: pairing.SignerFrameRecoveryKeyAnnouncement, Artifact: &backupArtifact},
			want:  relayv1.SignerFrame_RecoveryKeyAnnouncement_case.String(),
		},
		{
			name:  "share backup",
			frame: pairing.SignerFrame{Kind: pairing.SignerFrameShareBackup, Artifact: &backupArtifact},
			want:  relayv1.SignerFrame_ShareBackup_case.String(),
		},
		{
			name:  "backup attestation",
			frame: pairing.SignerFrame{Kind: pairing.SignerFrameBackupAttestation, Artifact: &backupArtifact},
			want:  relayv1.SignerFrame_BackupAttestation_case.String(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			wire, err := encodeSignerFrame(tc.frame, testBackends())
			require.NoError(t, err)
			require.Equal(t, tc.want, wire.WhichPayload().String())
		})
	}

	require.Len(t, cases, 16, "a class was added to the contract without a case here")
}

// The exact bytes travel: nothing in this repository re-encodes or re-signs a
// stored artifact, so the mapping must not touch either half.
func TestAnArtifactTravelsByteForByte(t *testing.T) {
	t.Parallel()

	canonical := []byte{0x00, 0xff, 0x10, 0x7f}
	signature := []byte{0x01, 0x02, 0x03}

	wire, err := encodeSignerFrame(pairing.SignerFrame{
		Kind: pairing.SignerFrameResponse,
		Response: &pairing.ControlResponse{
			Class:    pairing.ResponseKeyAttestation,
			Artifact: pairing.SignedArtifact{Canonical: canonical, IdentitySignature: signature},
		},
	}, testBackends())
	require.NoError(t, err)

	attestation := wire.GetKeyAttestation()
	require.Equal(t, canonical, attestation.GetCanonical())
	require.Equal(t, signature, attestation.GetIdentitySignature())
}

// A key generation reports its result in the key attestation frame only: no
// response class this signer answers with lands in the DKG attestation frame.
func TestNoResponseClassMapsToTheDKGAttestationFrame(t *testing.T) {
	t.Parallel()

	for _, class := range pairing.ResponseClassValues() {
		wire, err := encodeSignerFrame(pairing.SignerFrame{
			Kind: pairing.SignerFrameResponse,
			Response: &pairing.ControlResponse{
				Class:    class,
				Artifact: pairing.SignedArtifact{Canonical: []byte{0x01}, IdentitySignature: []byte{0x02}},
			},
		}, testBackends())
		require.NoErrorf(t, err, "response class %s is not mapped", class)
		require.NotEqualf(t, relayv1.SignerFrame_DkgAttestation_case, wire.WhichPayload(),
			"response class %s lands in the DKG attestation frame", class)
	}
}

func TestEveryInboundClassIsMapped(t *testing.T) {
	t.Parallel()

	id := uuid.New()

	cases := []struct {
		name  string
		build func() *relayv1.HubFrame
		kind  pairing.HubFrameKind
		class pairing.ControlClass
	}{
		{
			name: "hello",
			build: func() *relayv1.HubFrame {
				frame := &relayv1.HubFrame{}
				frame.SetHubHello(relayv1.HubHello_builder{
					HubId: id[:], SignerId: id[:], ProtocolVersion: new(uint64(protocol.SignerProtocolV2)),
					HubReleaseVersion: new("1.0.0"),
					Support: relayv1.SupportStatus_builder{
						State:         relayv1.SupportState_SUPPORT_STATE_SUPPORTED.Enum(),
						LatestRelease: new("1.0.0"),
					}.Build(),
				}.Build())

				return frame
			},
			kind: pairing.HubFrameHello,
		},
		{
			name: "heartbeat",
			build: func() *relayv1.HubFrame {
				frame := &relayv1.HubFrame{}
				frame.SetHeartbeat(
					relayv1.Heartbeat_builder{SignerId: id[:], SessionGeneration: new(uint64(4))}.Build(),
				)

				return frame
			},
			kind: pairing.HubFrameHeartbeat,
		},
		{
			name: "invitation",
			build: func() *relayv1.HubFrame {
				frame := &relayv1.HubFrame{}
				frame.SetVaultInvitation(relayv1.VaultInvitation_builder{ManifestCanonical: []byte("manifest")}.Build())

				return frame
			},
			kind:  pairing.HubFrameControl,
			class: pairing.ControlVaultInvitation,
		},
		{
			name: "ceremony start",
			build: func() *relayv1.HubFrame {
				frame := &relayv1.HubFrame{}
				frame.SetAccountManifest(relayv1.AccountManifest_builder{
					AccountId: id[:], AttemptId: id[:], KeyEpoch: new(uint64(0)),
					ManifestCanonical: []byte("account-manifest"),
				}.Build())

				return frame
			},
			kind:  pairing.HubFrameControl,
			class: pairing.ControlAccountManifest,
		},
		{
			name: "activation request",
			build: func() *relayv1.HubFrame {
				frame := &relayv1.HubFrame{}
				frame.SetActivationRequest(relayv1.ActivationRequest_builder{
					ChallengeCanonical: []byte("challenge"), AttemptId: id[:], QuorumSignerIds: [][]byte{id[:]},
				}.Build())

				return frame
			},
			kind:  pairing.HubFrameControl,
			class: pairing.ControlActivationRequest,
		},
		{
			name: "certificate",
			build: func() *relayv1.HubFrame {
				frame := &relayv1.HubFrame{}
				frame.SetAccountCertificate(relayv1.AccountCertificate_builder{
					CertificateCanonical: []byte("certificate"),
					Acceptances: []*relayv1.CertificateAcceptance{
						relayv1.CertificateAcceptance_builder{
							Canonical: []byte("acceptance"), IdentitySignature: []byte("sig"),
						}.Build(),
					},
				}.Build())

				return frame
			},
			kind:  pairing.HubFrameControl,
			class: pairing.ControlAccountCertificate,
		},
		{
			name: "transaction decision",
			build: func() *relayv1.HubFrame {
				frame := &relayv1.HubFrame{}
				frame.SetTransactionDecisionRequest(
					relayv1.TransactionDecisionRequest_builder{IntentCanonical: []byte("intent")}.Build())

				return frame
			},
			kind:  pairing.HubFrameControl,
			class: pairing.ControlTransactionDecision,
		},
		{
			name: "signing attempt",
			build: func() *relayv1.HubFrame {
				frame := &relayv1.HubFrame{}
				frame.SetSigningAttemptRequest(relayv1.SigningAttemptRequest_builder{
					IntentCanonical: []byte("intent"), AttemptId: id[:], AttemptDeadlineUnixMs: new(int64(9)),
				}.Build())

				return frame
			},
			kind:  pairing.HubFrameControl,
			class: pairing.ControlSigningAttempt,
		},
		{
			name: "account closed",
			build: func() *relayv1.HubFrame {
				frame := &relayv1.HubFrame{}
				frame.SetAccountClosed(relayv1.AccountClosed_builder{
					AccountId:           id[:],
					AccountManifestHash: []byte("sha256:abcd"),
					Reason:              new("hub_refused"),
				}.Build())

				return frame
			},
			kind:  pairing.HubFrameControl,
			class: pairing.ControlAccountClosed,
		},
		{
			name: "envelope",
			build: func() *relayv1.HubFrame {
				frame := &relayv1.HubFrame{}
				frame.SetMpcRelay(relayv1.RelayEnvelope_builder{
					HeaderCanonical: decodableHeaderBytes(id),
					MessageId:       id[:], AttemptId: id[:], SenderSignerId: id[:], RecipientSignerId: id[:],
					Ciphertext: []byte("opaque"), Sequence: new(uint64(2)),
				}.Build())

				return frame
			},
			kind: pairing.HubFrameEnvelope,
		},
		{
			name: "relay stored",
			build: func() *relayv1.HubFrame {
				frame := &relayv1.HubFrame{}
				frame.SetRelayStored(relayv1.RelayStored_builder{MessageId: id[:], AttemptId: id[:]}.Build())

				return frame
			},
			kind: pairing.HubFrameRelayStored,
		},
		{
			name: "protocol error",
			build: func() *relayv1.HubFrame {
				frame := &relayv1.HubFrame{}
				frame.SetProtocolError(relayv1.ProtocolError_builder{
					Code:    relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_SESSION_PREEMPTED.Enum(),
					Message: new("newer session"),
				}.Build())

				return frame
			},
			kind: pairing.HubFrameError,
		},
		{
			name: "ceremony abort",
			build: func() *relayv1.HubFrame {
				frame := &relayv1.HubFrame{}
				frame.SetCeremonyAbort(relayv1.CeremonyAbort_builder{
					AttemptId: id[:], AccountId: id[:], AccountManifestHash: []byte("sha256:abcd"),
				}.Build())

				return frame
			},
			kind: pairing.HubFrameCeremonyAbort,
		},
		{
			name: "vault revision notice",
			build: func() *relayv1.HubFrame {
				return noticeFrame(relayv1.VaultRevisionNotice_builder{
					ManifestCanonical: []byte("manifest"),
					ClientStopped:     relayv1.VaultRevisionStopped_builder{}.Build(),
				}.Build())
			},
			kind: pairing.HubFrameControl, class: pairing.ControlVaultRevisionNotice,
		},
		{
			name:  "vault lineage",
			build: func() *relayv1.HubFrame { return lineageFrame(id[:], wireVersions(1)) },
			kind:  pairing.HubFrameControl, class: pairing.ControlVaultLineage,
		},
		{
			name:  "own decisions",
			build: func() *relayv1.HubFrame { return ownDecisionsFrame(id[:], wireOwnDecisions(1)) },
			kind:  pairing.HubFrameControl, class: pairing.ControlOwnDecisions,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			frame, err := decodeHubFrame(tc.build())
			require.NoError(t, err)
			require.Equal(t, tc.kind, frame.Kind)

			if tc.kind == pairing.HubFrameControl {
				require.Equal(t, tc.class, frame.Control.Class)
			}
		})
	}

	require.Len(t, cases, 16, "a class was added to the contract without a case here")
}

// The schema only grows, so a frame whose payload this build does not
// recognise -- none at all, or a case a later contract added, which the
// Protobuf runtime keeps as an unknown field -- decodes as the unknown kind,
// without an error: the session decides what to do with it, and it answers
// rather than ending anything.
func TestAFramePayloadThisBuildDoesNotKnowDecodesAsUnknown(t *testing.T) {
	t.Parallel()

	cases := map[string]func(t *testing.T) *relayv1.HubFrame{
		"no payload at all": func(*testing.T) *relayv1.HubFrame { return &relayv1.HubFrame{} },
		"a payload case a later contract added": func(t *testing.T) *relayv1.HubFrame {
			t.Helper()

			return laterPayloadFrame(t)
		},
	}

	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			frame, err := decodeHubFrame(build(t))

			require.NoError(t, err)
			require.Equal(t, pairing.HubFrameUnknown, frame.Kind)
		})
	}
}

// laterPayloadFrame is a hub frame whose only payload is a field number this
// contract does not declare, as a newer Hub would send one.
func laterPayloadFrame(t *testing.T) *relayv1.HubFrame {
	t.Helper()

	raw := protowire.AppendTag(nil, laterPayloadField, protowire.BytesType)
	raw = protowire.AppendBytes(raw, []byte("a later contract's frame"))

	frame := &relayv1.HubFrame{}
	require.NoError(t, proto.Unmarshal(raw, frame))
	require.Equal(t, relayv1.HubFrame_Payload_not_set_case, frame.WhichPayload())

	return frame
}

// laterPayloadField is far above every field number the hub frame declares.
const laterPayloadField protowire.Number = 1000

// A code a later contract added is carried as its number and reads as
// unknown; the frame it arrived on decodes like any other protocol error.
func TestAnErrorCodeThisBuildDoesNotDeclareIsCarriedAsItsNumber(t *testing.T) {
	t.Parallel()

	frame := &relayv1.HubFrame{}
	frame.SetProtocolError(relayv1.ProtocolError_builder{Code: relayv1.ProtocolErrorCode(99).Enum()}.Build())

	decoded, err := decodeHubFrame(frame)

	require.NoError(t, err)
	require.Equal(t, pairing.HubFrameError, decoded.Kind)
	require.Equal(t, pairing.ErrorCode(99), decoded.Error.Code)
	require.NotContains(t, pairing.ErrorCodes(), decoded.Error.Code)
}

// Malformed payloads in a declared frame class must not acquire the
// process-terminal sentinel used for unknown required frames.
func TestAnUndecodablePayloadKeepsItsClassAndItsCorrelation(t *testing.T) {
	t.Parallel()

	id := uuid.New()

	cases := map[string]struct {
		build func() *relayv1.HubFrame
		kind  pairing.HubFrameKind
	}{
		"a three-byte message id": {
			build: func() *relayv1.HubFrame {
				frame := &relayv1.HubFrame{}
				frame.SetMpcRelay(relayv1.RelayEnvelope_builder{
					HeaderCanonical: decodableHeaderBytes(id),
					MessageId:       []byte{0x01, 0x02, 0x03},
					AttemptId:       id[:], AccountId: id[:], SenderSignerId: id[:],
				}.Build())

				return frame
			},
			kind: pairing.HubFrameEnvelope,
		},
		"a truncated signed header": {
			build: func() *relayv1.HubFrame {
				frame := &relayv1.HubFrame{}
				frame.SetMpcRelay(relayv1.RelayEnvelope_builder{
					HeaderCanonical: decodableHeaderBytes(id)[:7],
					MessageId:       id[:], AttemptId: id[:], AccountId: id[:], SenderSignerId: id[:],
				}.Build())

				return frame
			},
			kind: pairing.HubFrameEnvelope,
		},
		"a control announcement with a malformed account id": {
			build: func() *relayv1.HubFrame {
				frame := &relayv1.HubFrame{}
				frame.SetAccountManifest(relayv1.AccountManifest_builder{
					AccountId: []byte{0x00}, AttemptId: id[:],
				}.Build())

				return frame
			},
			kind: pairing.HubFrameControl,
		},
		"an account closed with a malformed account id": {
			build: func() *relayv1.HubFrame {
				frame := &relayv1.HubFrame{}
				frame.SetAccountClosed(relayv1.AccountClosed_builder{
					AccountId: []byte{0x00}, Reason: new("hub_refused"),
				}.Build())

				return frame
			},
			kind: pairing.HubFrameControl,
		},
		"a relay receipt with a fifteen-byte message id": {
			build: func() *relayv1.HubFrame {
				frame := &relayv1.HubFrame{}
				frame.SetRelayStored(relayv1.RelayStored_builder{
					MessageId: id[:15], AttemptId: id[:],
				}.Build())

				return frame
			},
			kind: pairing.HubFrameRelayStored,
		},
		"a protocol error with a fifteen-byte attempt id": {
			build: func() *relayv1.HubFrame {
				frame := &relayv1.HubFrame{}
				frame.SetProtocolError(relayv1.ProtocolError_builder{
					Code:      relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_CONTROL_OVERLOAD.Enum(),
					AttemptId: id[:15], AccountId: id[:],
				}.Build())

				return frame
			},
			kind: pairing.HubFrameError,
		},
		"a heartbeat with a two-byte signer id": {
			build: func() *relayv1.HubFrame {
				frame := &relayv1.HubFrame{}
				frame.SetHeartbeat(relayv1.Heartbeat_builder{SignerId: []byte{0x01, 0x02}}.Build())

				return frame
			},
			kind: pairing.HubFrameHeartbeat,
		},
		"an activation request with a malformed quorum member": {
			build: func() *relayv1.HubFrame {
				frame := &relayv1.HubFrame{}
				frame.SetActivationRequest(relayv1.ActivationRequest_builder{
					QuorumSignerIds: [][]byte{{0xaa}}, AttemptId: id[:],
				}.Build())

				return frame
			},
			kind: pairing.HubFrameControl,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			frame, err := decodeHubFrame(tc.build())

			require.ErrorIs(t, err, pairing.ErrUndecodableFrame)
			require.NotErrorIs(t, err, pairing.ErrUnmappableFrame,
				"a malformed payload must not read as a frame outside the contract")
			require.Equal(t, tc.kind, frame.Kind, "the frame class did not survive the decode failure")
		})
	}
}

// The correlation the refusal needs has to survive the field that failed:
// an answer naming nothing would leave the Hub redelivering the same bytes
// until the attempt's deadline.
func TestAnUndecodableEnvelopeKeepsEveryIdentifierThatDidDecode(t *testing.T) {
	t.Parallel()

	attempt, account, sender := uuid.New(), uuid.New(), uuid.New()

	wire := &relayv1.HubFrame{}
	wire.SetMpcRelay(relayv1.RelayEnvelope_builder{
		HeaderCanonical: decodableHeaderBytes(attempt),
		MessageId:       []byte{0x01, 0x02, 0x03},
		AttemptId:       attempt[:], AccountId: account[:], SenderSignerId: sender[:],
		KeyEpoch: new(uint64(7)),
	}.Build())

	frame, err := decodeHubFrame(wire)

	require.ErrorIs(t, err, pairing.ErrUndecodableFrame)
	require.Equal(t, attempt, frame.Envelope.AttemptID.UUID())
	require.Equal(t, account, frame.Envelope.AccountID.UUID())
	require.Equal(t, sender, frame.Envelope.SenderSignerID.UUID())
	require.Equal(t, uint64(7), frame.Envelope.KeyEpoch)
	require.True(t, frame.Envelope.MessageID.IsZero(), "the field that failed must read as unknown")
}

// An empty identifier field is the contract's "this axis is not known", and it
// has to read as the zero identifier rather than as a malformed one --
// otherwise every error frame without an account would be refused.
func TestAnAbsentIdentifierReadsAsZero(t *testing.T) {
	t.Parallel()

	frame := &relayv1.HubFrame{}
	frame.SetProtocolError(relayv1.ProtocolError_builder{
		Code: relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_CONTROL_OVERLOAD.Enum(),
	}.Build())

	decoded, err := decodeHubFrame(frame)

	require.NoError(t, err)
	require.True(t, decoded.Error.AccountID.IsZero())
	require.True(t, decoded.Error.AttemptID.IsZero())
}

// Every code round-trips through one table, so a code cannot be mapped one way
// and forgotten the other.
func TestEveryActionableErrorCodeRoundTrips(t *testing.T) {
	t.Parallel()

	for _, code := range pairing.ErrorCodes() {
		if code == pairing.ErrorUnspecified {
			continue
		}

		decoded, err := decodeErrorCode(*encodeErrorCode(code))

		require.NoError(t, err)
		require.Equal(t, code, decoded)
	}
}

// The unspecified code is also what an error frame whose code was never set
// looks like on the wire, and it names nothing at all, so the frame does not
// decode. It keeps its class: a protocol error is never answered, so the
// session drops it, and before the handshake it ends only the attempt.
func TestAnErrorFrameWithNoCodeIsUndecodableAndKeepsItsClass(t *testing.T) {
	t.Parallel()

	frame := &relayv1.HubFrame{}
	frame.SetProtocolError(relayv1.ProtocolError_builder{Message: new("nothing in particular")}.Build())

	decoded, err := decodeHubFrame(frame)

	require.ErrorIs(t, err, pairing.ErrUndecodableFrame)
	require.NotErrorIs(t, err, pairing.ErrUnmappableFrame)
	require.Equal(t, pairing.HubFrameError, decoded.Kind)
}

// The peer's own message text never enters this process. It is bytes an
// untrusted Hub chose, and a message that is never carried cannot later be
// logged by accident.
func TestThePeersMessageTextIsNotCarriedInland(t *testing.T) {
	t.Parallel()

	frame := &relayv1.HubFrame{}
	frame.SetProtocolError(relayv1.ProtocolError_builder{
		Code:    relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_SESSION_PREEMPTED.Enum(),
		Message: new("PEER-CONTROLLED-TEXT"),
	}.Build())

	decoded, err := decodeHubFrame(frame)

	require.NoError(t, err)
	require.Empty(t, decoded.Error.Message)
	require.NotContains(t, fmt.Sprintf("%+v", decoded), "PEER-CONTROLLED-TEXT")
}

// decodableHeaderBytes is a signed routing header that parses. The mapping
// checks that it does, so every fixture that is not ABOUT a broken header
// needs a real one.
func decodableHeaderBytes(id uuid.UUID) []byte {
	return envelope.Header{
		Version:             envelope.HeaderVersion,
		ProtocolVersion:     protocol.SignerProtocolV2,
		MessageID:           id,
		AccountID:           id,
		AccountManifestHash: "sha256:0000",
		KeyEpoch:            0,
		AttemptID:           id,
		Suite:               protocol.SuiteCBMPCEcdsaMPACv1,
		SenderSignerID:      id,
		RecipientSignerID:   id,
		Round:               1,
		Sequence:            1,
		CreatedAtUnixMs:     1,
		ExpiresAtUnixMs:     2,
	}.Canonical()
}

// An outbound frame whose union arm is empty is refused rather than sent as a
// frame with no payload, which the far side would have to treat as unknown.
func TestAnEmptyOutboundUnionIsRefused(t *testing.T) {
	t.Parallel()

	_, err := encodeSignerFrame(pairing.SignerFrame{Kind: pairing.SignerFrameHello}, testBackends())

	require.ErrorIs(t, err, pairing.ErrUnmappableFrame)
}

// Advertise every supported backend descriptor without dropping fields.
func TestHelloAnnouncesEveryDescriptor(t *testing.T) {
	t.Parallel()

	announced := []pairing.BackendDescriptor{
		{
			Suite:   protocol.SuiteCBMPCEcdsaMPACv1,
			Curve:   protocol.CurveSecp256k1,
			Backend: "cb-mpc-go",
			Version: "cb-mpc/v0.2.1+cb-mpc-go/v0.1.0-beta",
		},
		{
			Suite:   protocol.SuiteCBMPCEddsaMPACv1,
			Curve:   protocol.CurveEd25519,
			Backend: "cb-mpc-go",
			Version: "cb-mpc/v0.2.1+cb-mpc-go/v0.1.0-beta",
		},
	}

	frame, err := encodeSignerFrame(helloFrame(), announced)
	require.NoError(t, err)

	reported := frame.GetSignerHello().GetBackendDescriptors()
	require.Len(t, reported, len(announced), "the hello dropped a backend this build supports")

	for index, want := range announced {
		require.Equal(t, string(want.Suite), reported[index].GetSuite())
		require.Equal(t, string(want.Curve), reported[index].GetCurve())
		require.Equal(t, want.Backend, reported[index].GetBackend())
		require.Equal(t, want.Version, reported[index].GetVersion())
	}
}

// An incomplete descriptor is dropped from the array, and a hello left with an
// empty array is refused before it reaches the wire.
//
// Both halves follow from the Hub REPLACING rather than merging: a half-filled
// entry would be stored as a backend nobody can run, and an empty array is a
// hello the Hub answers with UNSUPPORTED_PROTOCOL. Refusing locally says the
// same thing one round trip earlier and without a peer's help.
func TestAnIncompleteBackendDescriptorIsNotAnnounced(t *testing.T) {
	t.Parallel()

	usable := pairing.BackendDescriptor{
		Suite: protocol.SuiteCBMPCEcdsaMPACv1, Curve: protocol.CurveSecp256k1,
		Backend: "cb-mpc-go", Version: "cb-mpc/v0.2.1+cb-mpc-go/v0.1.0-beta",
	}
	halfFilled := pairing.BackendDescriptor{
		Suite: protocol.SuiteCBMPCEddsaMPACv1, Curve: protocol.CurveEd25519, Backend: "cb-mpc-go",
	}

	frame, err := encodeSignerFrame(helloFrame(), []pairing.BackendDescriptor{usable, halfFilled})
	require.NoError(t, err)

	reported := frame.GetSignerHello().GetBackendDescriptors()
	require.Len(t, reported, 1, "the half-filled descriptor was announced anyway")
	require.Equal(t, string(usable.Suite), reported[0].GetSuite())

	_, err = encodeSignerFrame(helloFrame(), []pairing.BackendDescriptor{halfFilled})
	require.ErrorIs(t, err, pairing.ErrUnmappableFrame,
		"a hello announcing no usable backend must not reach the wire")

	_, err = encodeSignerFrame(helloFrame(), nil)
	require.ErrorIs(t, err, pairing.ErrUnmappableFrame,
		"a hello announcing nothing at all must not reach the wire")
}

// helloFrame is a well-formed outbound hello for the cases that are about what
// travels BESIDE its signed body.
func helloFrame() pairing.SignerFrame {
	return pairing.SignerFrame{
		Kind: pairing.SignerFrameHello,
		Hello: &pairing.SignerHello{
			SignerID: ids.SignerID(uuid.New()), SessionGeneration: 1,
			ProtocolVersion: protocol.SignerProtocolV2, IdentitySignature: []byte("sig"),
		},
	}
}

// A refusal that names no key epoch is encoded as a frame that names no key
// epoch, and one that names epoch ZERO is encoded as naming it.
//
// The two are different statements and the wire has room for both: epoch zero
// is the real epoch of every initial key generation, so a mapping that always
// wrote a present value would report "this signer read epoch 0" for a frame it
// could not read at all — and the Hub would correlate the refusal to work that
// has nothing to do with it.
func TestAnAbsentKeyEpochStaysAbsentOnTheWire(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		epoch   *uint64
		present bool
	}{
		{name: "a refusal that read no header", epoch: nil, present: false},
		{name: "a refusal about the initial epoch", epoch: new(uint64(0)), present: true},
		{name: "a refusal about a later epoch", epoch: new(uint64(4)), present: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			frame, err := encodeSignerFrame(pairing.SignerFrame{
				Kind: pairing.SignerFrameError,
				Error: &pairing.ProtocolError{
					Code: pairing.ErrorInvalidEnvelope, KeyEpoch: tc.epoch,
				},
			}, testBackends())
			require.NoError(t, err)

			require.Equal(t, tc.present, frame.GetProtocolError().HasKeyEpoch())

			if tc.present {
				require.Equal(t, *tc.epoch, frame.GetProtocolError().GetKeyEpoch())
			}
		})
	}
}

// The same absence survives the inbound direction: a Hub refusal that names no
// epoch is not read as naming the first one.
func TestAReportedRefusalKeepsTheEpochItDidNotName(t *testing.T) {
	t.Parallel()

	id := uuid.New()

	build := func(epoch *uint64) *relayv1.HubFrame {
		wire := &relayv1.HubFrame{}
		wire.SetProtocolError(relayv1.ProtocolError_builder{
			Code:      relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_INVALID_ENVELOPE.Enum(),
			AccountId: id[:],
			AttemptId: id[:],
			SignerId:  id[:],
			MessageId: id[:],
			KeyEpoch:  epoch,
		}.Build())

		return wire
	}

	absent, err := decodeHubFrame(build(nil))
	require.NoError(t, err)
	require.Nil(t, absent.Error.KeyEpoch, "an unnamed epoch was read as the initial one")

	named, err := decodeHubFrame(build(new(uint64(0))))
	require.NoError(t, err)
	require.NotNil(t, named.Error.KeyEpoch, "an epoch the Hub did name was dropped")
	require.Equal(t, uint64(0), *named.Error.KeyEpoch)
}

// The name rides the hello the way the backend descriptor does: beside the
// signed body, never inside it. Nothing here re-derives the signature, so the
// only thing this can prove is that the field arrives and the signature the
// caller handed over is passed through untouched — which is exactly the
// property a Hub relies on when it reads a name from an authenticated session.
func TestTheHelloCarriesTheAnnouncedNameBesideItsUntouchedSignature(t *testing.T) {
	t.Parallel()

	signature := []byte("sig")

	frame, err := encodeSignerFrame(pairing.SignerFrame{
		Kind: pairing.SignerFrameHello,
		Hello: &pairing.SignerHello{
			SignerID: ids.SignerID(uuid.New()), SessionGeneration: 1,
			ProtocolVersion: protocol.SignerProtocolV2, IdentitySignature: signature,
			Name: "owner-node",
		},
	}, testBackends())
	require.NoError(t, err)

	require.Equal(t, "owner-node", frame.GetSignerHello().GetName())
	require.Equal(t, signature, frame.GetSignerHello().GetIdentitySignature())
}

// A signer with no name reports no name, exactly as an incomplete backend
// descriptor reports nothing: an empty field is "nothing to say", and the Hub
// keeps whatever its catalogue already holds. The API process refuses pairing
// before a name exists, so this is the defensive path rather than a state a
// deployment reaches.
func TestAnUnnamedSignerAnnouncesNoNameAtAll(t *testing.T) {
	t.Parallel()

	frame, err := encodeSignerFrame(pairing.SignerFrame{
		Kind: pairing.SignerFrameHello,
		Hello: &pairing.SignerHello{
			SignerID: ids.SignerID(uuid.New()), SessionGeneration: 1,
			ProtocolVersion: protocol.SignerProtocolV2, IdentitySignature: []byte("sig"),
		},
	}, testBackends())
	require.NoError(t, err)

	require.False(t, frame.GetSignerHello().HasName(), "an unnamed signer sent a name field")
}

// Every declared status is decoded from its own wire value. The table lives
// here rather than in the adapter because the adapter only ever decodes: a
// status the contract declares and the mapping forgets would otherwise reach
// the product vocabulary as UNSPECIFIED and look like a Hub saying nothing.
func TestEverySignerNameStatusIsDecodedFromItsWireValue(t *testing.T) {
	t.Parallel()

	wire := map[pairing.SignerNameStatus]relayv1.SignerNameStatus{
		pairing.SignerNameUnspecified: relayv1.SignerNameStatus_SIGNER_NAME_STATUS_UNSPECIFIED,
		pairing.SignerNameAccepted:    relayv1.SignerNameStatus_SIGNER_NAME_STATUS_ACCEPTED,
		pairing.SignerNameConflict:    relayv1.SignerNameStatus_SIGNER_NAME_STATUS_CONFLICT,
	}

	require.Len(t, wire, len(pairing.SignerNameStatuses()),
		"a status was declared without a wire value beside it here")

	for _, status := range pairing.SignerNameStatuses() {
		value, declared := wire[status]
		require.True(t, declared, "status %s has no wire value", status)
		require.Equal(t, status, decodeSignerNameStatus(value))
	}
}

// A status this build has no name for is folded into the unspecified one
// rather than refused. It is the deliberate opposite of decodeErrorCode: an
// error code names an ACTION and one with no action is a frame this signer
// cannot act on, while a name status names nothing to do at all — and the plan
// fixes that no name may ever end a session.
func TestAnUnknownNameStatusIsToleratedAsUnspecified(t *testing.T) {
	t.Parallel()

	require.Equal(t, pairing.SignerNameUnspecified, decodeSignerNameStatus(relayv1.SignerNameStatus(99)))
}

// The Hub's answer reaches the product vocabulary. On a conflict the name it
// carries is the one the catalogue KEPT, which is why the two fields are read
// together rather than the status alone.
func TestTheHubHelloCarriesTheNameAnswer(t *testing.T) {
	t.Parallel()

	wire := supportedHubHello()
	wire.SetSignerName("someone-else")
	wire.SetSignerNameStatus(relayv1.SignerNameStatus_SIGNER_NAME_STATUS_CONFLICT)

	decoded, err := decodeHubHello(wire)
	require.NoError(t, err)

	require.Equal(t, "someone-else", decoded.Hello.SignerName)
	require.Equal(t, pairing.SignerNameConflict, decoded.Hello.SignerNameStatus)
}

// A Hub that says nothing about the name — an older one, or one that simply
// had nothing to answer — decodes as the unspecified status and no name, and
// the hello is otherwise a perfectly ordinary one.
func TestAHubHelloWithNoNameAnswerDecodesAsUnspecified(t *testing.T) {
	t.Parallel()

	decoded, err := decodeHubHello(supportedHubHello())
	require.NoError(t, err)

	require.Empty(t, decoded.Hello.SignerName)
	require.Equal(t, pairing.SignerNameUnspecified, decoded.Hello.SignerNameStatus)
}

// A hub hello with a field outside the contract does not decode, and it keeps
// its kind, as a refusal does: a hello this signer cannot read is one failed
// attempt, never a reason to end the process.
func TestAMalformedHubHelloIsUndecodableAndKeepsItsKind(t *testing.T) {
	t.Parallel()

	cases := map[string]func(*relayv1.HubHello){
		"a release with a v":     func(w *relayv1.HubHello) { w.SetHubReleaseVersion("v1.0.0") },
		"no latest release":      func(w *relayv1.HubHello) { w.GetSupport().SetLatestRelease("") },
		"a five-byte hub id":     func(w *relayv1.HubHello) { w.SetHubId([]byte{1, 2, 3, 4, 5}) },
		"a three-byte signer id": func(w *relayv1.HubHello) { w.SetSignerId([]byte{1, 2, 3}) },
	}

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			wire := supportedHubHello()
			mutate(wire)

			decoded, err := decodeHubHello(wire)
			require.ErrorIs(t, err, pairing.ErrUndecodableFrame)
			require.NotErrorIs(t, err, pairing.ErrUnmappableFrame)
			require.Equal(t, pairing.HubFrameHello, decoded.Kind)
		})
	}
}

// supportedHubHello is a hub hello carrying only the fields every protocol 2
// hello must: the Hub's release and a supported status.
func supportedHubHello() *relayv1.HubHello {
	return relayv1.HubHello_builder{
		HubReleaseVersion: new("1.0.0"),
		Support: relayv1.SupportStatus_builder{
			State:         relayv1.SupportState_SUPPORT_STATE_SUPPORTED.Enum(),
			LatestRelease: new("1.0.0"),
		}.Build(),
	}.Build()
}

// Every payload the 0.3.0 inventory declares is driven through this mapping,
// in the direction the adapter implements for it, and the bytes it carries are
// compared on the other side.
//
// Twenty is the whole contract: eleven cases outbound and twelve inbound, of
// which heartbeat, the MPC relay envelope and the protocol error appear on
// both. A class missing from a mapping is not a compile error and not a test
// failure anywhere else -- it is a frame the session refuses at runtime for a
// reason no test names -- so the count is asserted, and a frame added to the
// contract without a case here fails on that count rather than in production.
func TestEveryFrameRoundTrips(t *testing.T) {
	t.Parallel()

	cases := map[string]func(*testing.T){
		// --- signer to Hub ---
		"SignerHello":            roundTripSignerHello,
		"Heartbeat/outbound":     roundTripHeartbeatOut,
		"VaultAcceptance":        roundTripResponse(pairing.ResponseVaultAcceptance, vaultAcceptanceBytes),
		"KeyAttestation":         roundTripResponse(pairing.ResponseKeyAttestation, keyAttestationBytes),
		"ActivationAttestation":  roundTripActivationAttestation,
		"CertificateAcceptance":  roundTripResponse(pairing.ResponseCertificateAcceptance, certificateAcceptanceBytes),
		"TransactionApproval":    roundTripResponse(pairing.ResponseTransactionApproval, transactionApprovalBytes),
		"TransactionResult":      roundTripResponse(pairing.ResponseTransactionResult, transactionResultBytes),
		"RelayEnvelope/outbound": roundTripEnvelopeOut,
		"RelayAccepted":          roundTripRelayAccepted,
		"ProtocolError/outbound": roundTripErrorOut,

		// --- Hub to signer ---
		"HubHello":                   roundTripHubHello,
		"Heartbeat/inbound":          roundTripHeartbeatIn,
		"VaultInvitation":            roundTripVaultInvitation,
		"AccountManifest":            roundTripAccountManifest,
		"ActivationRequest":          roundTripActivationRequest,
		"AccountCertificate":         roundTripAccountCertificate,
		"TransactionDecisionRequest": roundTripTransactionDecision,
		"SigningAttemptRequest":      roundTripSigningAttempt,
		"AccountClosed":              roundTripAccountClosed,
		"RelayEnvelope/inbound":      roundTripEnvelopeIn,
		"RelayStored":                roundTripRelayStored,
		"ProtocolError/inbound":      roundTripErrorIn,
		"CeremonyAbort":              roundTripCeremonyAbort,
		"UpdateRequired":             roundTripUpdateRequired,
	}

	require.Len(t, cases, 25,
		"a payload case was added to the contract without a round trip here")

	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			run(t)
		})
	}
}

// The three artifact payloads that differ only in which arm they land on share
// one round trip: the exact stored bytes travel, and nothing re-encodes or
// re-signs them.
func roundTripResponse(
	class pairing.ResponseClass, read artifactReader,
) func(*testing.T) {
	return func(t *testing.T) {
		t.Helper()

		artifact := pairing.SignedArtifact{
			Canonical:         []byte{0x00, 0xff, 0x10, 0x7f},
			IdentitySignature: []byte{0x01, 0x02, 0x03},
		}

		frame, err := encodeSignerFrame(pairing.SignerFrame{
			Kind:     pairing.SignerFrameResponse,
			Response: &pairing.ControlResponse{Class: class, Artifact: artifact},
		}, testBackends())
		require.NoError(t, err)

		got := read(frame)
		require.Equal(t, artifact.Canonical, got.Canonical)

		// The transaction result carries no identity signature on the wire at
		// all: its canonical artifact is already a signed core artifact.
		if class != pairing.ResponseTransactionResult {
			require.Equal(t, artifact.IdentitySignature, got.Signature)
		}
	}
}

// wireArtifact is the pair of byte fields one response arm carries. It is a
// struct rather than two returns of the same type because the two are exactly
// the values a caller must not swap.
type wireArtifact struct {
	Canonical []byte
	Signature []byte
}

// artifactReader reads that pair off one arm, so the five arms that differ
// only in which arm they are can share a round trip.
type artifactReader func(*relayv1.SignerFrame) wireArtifact

func vaultAcceptanceBytes(f *relayv1.SignerFrame) wireArtifact {
	return wireArtifact{
		Canonical: f.GetVaultAcceptance().GetAcceptanceCanonical(),
		Signature: f.GetVaultAcceptance().GetIdentitySignature(),
	}
}

func keyAttestationBytes(f *relayv1.SignerFrame) wireArtifact {
	attestation := f.GetKeyAttestation()

	return wireArtifact{
		Canonical: attestation.GetCanonical(),
		Signature: attestation.GetIdentitySignature(),
	}
}

func certificateAcceptanceBytes(f *relayv1.SignerFrame) wireArtifact {
	return wireArtifact{
		Canonical: f.GetCertificateAcceptance().GetCanonical(),
		Signature: f.GetCertificateAcceptance().GetIdentitySignature(),
	}
}

func transactionApprovalBytes(f *relayv1.SignerFrame) wireArtifact {
	return wireArtifact{
		Canonical: f.GetTransactionApproval().GetCanonical(),
		Signature: f.GetTransactionApproval().GetIdentitySignature(),
	}
}

func transactionResultBytes(f *relayv1.SignerFrame) wireArtifact {
	return wireArtifact{Canonical: f.GetTransactionResult().GetCanonical(), Signature: nil}
}

func roundTripSignerHello(t *testing.T) {
	t.Helper()

	signerID, hubID := ids.SignerID(uuid.New()), ids.HubID(uuid.New())
	hello := &pairing.SignerHello{
		SignerID: signerID, HubID: hubID, HubNonce: []byte("32-byte-challenge"),
		SessionGeneration: 42, SentAtUnixMs: 1_700_000_000_000,
		ProtocolVersion: protocol.SignerProtocolV2, IdentitySignature: []byte("sig"), Name: "owner",
		Release:      support.Release{Major: 0, Minor: 10, Patch: 2},
		Capabilities: []support.Capability{support.AccountDKGV1, support.FamilyV1(protocol.FamilyEVM)},
	}

	frame, err := encodeSignerFrame(
		pairing.SignerFrame{Kind: pairing.SignerFrameHello, Hello: hello}, testBackends())
	require.NoError(t, err)

	wire := frame.GetSignerHello()
	require.Equal(t, signerID.UUID(), mustUUIDBytes(t, wire.GetSignerId()))
	require.Equal(t, hubID.UUID(), mustUUIDBytes(t, wire.GetHubId()))
	require.Equal(t, hello.HubNonce, wire.GetHubNonce())
	require.Equal(t, hello.SessionGeneration, wire.GetSessionGeneration())
	require.Equal(t, hello.SentAtUnixMs, wire.GetSentAtUnixMs())
	require.Equal(t, uint64(hello.ProtocolVersion), wire.GetProtocolVersion())
	require.Equal(t, hello.IdentitySignature, wire.GetIdentitySignature())
	require.Equal(t, hello.Name, wire.GetName())
	require.Equal(t, "0.10.2", wire.GetReleaseVersion())
	require.Equal(t, []string{"account.dkg.v1", "family.evm.v1"}, wire.GetCapabilities(),
		"the capabilities are signed in this order, so the wire must carry exactly it")
	require.Len(t, wire.GetBackendDescriptors(), 1)
}

func roundTripHeartbeatOut(t *testing.T) {
	t.Helper()

	beat := pairing.Heartbeat{
		SignerID: ids.SignerID(uuid.New()), SessionGeneration: 7, SentAtUnixMs: 11,
	}

	frame, err := encodeSignerFrame(
		pairing.SignerFrame{Kind: pairing.SignerFrameHeartbeat, Heartbeat: &beat}, testBackends())
	require.NoError(t, err)

	wire := frame.GetHeartbeat()
	require.Equal(t, beat.SignerID.UUID(), mustUUIDBytes(t, wire.GetSignerId()))
	require.Equal(t, beat.SessionGeneration, wire.GetSessionGeneration())
	require.Equal(t, beat.SentAtUnixMs, wire.GetSentAtUnixMs())
}

func roundTripActivationAttestation(t *testing.T) {
	t.Helper()

	frame, err := encodeSignerFrame(pairing.SignerFrame{
		Kind: pairing.SignerFrameResponse,
		Response: &pairing.ControlResponse{
			Class:           pairing.ResponseActivationAttestation,
			Artifact:        pairing.SignedArtifact{Canonical: []byte("att"), IdentitySignature: []byte("sig")},
			QuorumSignature: []byte("quorum"),
		},
	}, testBackends())
	require.NoError(t, err)

	wire := frame.GetActivationAttestation()
	require.Equal(t, []byte("att"), wire.GetCanonical())
	require.Equal(t, []byte("sig"), wire.GetIdentitySignature())
	require.Equal(t, []byte("quorum"), wire.GetQuorumSignature(),
		"only the result party sets it, and when it does it must survive")
}

func roundTripEnvelopeOut(t *testing.T) {
	t.Helper()

	value := fullEnvelope(t)

	frame, err := encodeSignerFrame(
		pairing.SignerFrame{Kind: pairing.SignerFrameEnvelope, Envelope: &value}, testBackends())
	require.NoError(t, err)

	wire := frame.GetMpcRelay()
	require.Equal(t, value.HeaderCanonical, wire.GetHeaderCanonical())
	require.Equal(t, value.Encapsulation, wire.GetEncapsulation())
	require.Equal(t, value.Ciphertext, wire.GetCiphertext())
	require.Equal(t, value.SenderSignature, wire.GetSenderSignature())
	require.Equal(t, uint64(value.ProtocolVersion), wire.GetProtocolVersion())
	require.Equal(t, value.MessageID.UUID(), mustUUIDBytes(t, wire.GetMessageId()))
	require.Equal(t, value.AccountID.UUID(), mustUUIDBytes(t, wire.GetAccountId()))
	require.Equal(t, value.AccountManifestHash, wire.GetAccountManifestHash(),
		"the Hub compares this projection against the signed header before it stores anything")
	require.Equal(t, value.KeyEpoch, wire.GetKeyEpoch())
	require.Equal(t, value.AttemptID.UUID(), mustUUIDBytes(t, wire.GetAttemptId()))
	require.Equal(t, string(value.Suite), wire.GetSuite())
	require.Equal(t, value.SenderSignerID.UUID(), mustUUIDBytes(t, wire.GetSenderSignerId()))
	require.Equal(t, value.RecipientSignerID.UUID(), mustUUIDBytes(t, wire.GetRecipientSignerId()))
	require.Equal(t, value.Round, wire.GetRound())
	require.Equal(t, value.Sequence, wire.GetSequence())
	require.Equal(t, value.IssuedAtUnixMs, wire.GetIssuedAtUnixMs())
	require.Equal(t, value.ExpiresAtUnixMs, wire.GetExpiresAtUnixMs())
}

func roundTripRelayAccepted(t *testing.T) {
	t.Helper()

	receipt := pairing.RelayReceipt{
		MessageID: ids.MessageID(uuid.New()), AttemptID: ids.AttemptID(uuid.New()),
	}

	frame, err := encodeSignerFrame(
		pairing.SignerFrame{Kind: pairing.SignerFrameRelayAccepted, RelayAccepted: &receipt}, testBackends())
	require.NoError(t, err)

	require.Equal(t, receipt.MessageID.UUID(), mustUUIDBytes(t, frame.GetRelayAccepted().GetMessageId()))
	require.Equal(t, receipt.AttemptID.UUID(), mustUUIDBytes(t, frame.GetRelayAccepted().GetAttemptId()))
}

func roundTripErrorOut(t *testing.T) {
	t.Helper()

	refusal := &pairing.ProtocolError{
		Code: pairing.ErrorInvalidEnvelope, Message: "the relay envelope did not decode",
		ControlResourceID: []byte("resource"),
		AccountID:         ids.AccountID(uuid.New()),
		KeyEpoch:          new(uint64(3)),
		AttemptID:         ids.AttemptID(uuid.New()),
		MessageID:         ids.MessageID(uuid.New()),
		SignerID:          ids.SignerID(uuid.New()),
		SessionGeneration: 5,
	}

	frame, err := encodeSignerFrame(
		pairing.SignerFrame{Kind: pairing.SignerFrameError, Error: refusal}, testBackends())
	require.NoError(t, err)

	wire := frame.GetProtocolError()
	require.Equal(t, refusal.Message, wire.GetMessage())
	require.Equal(t, refusal.ControlResourceID, wire.GetControlResourceId())
	require.Equal(t, refusal.AccountID.UUID(), mustUUIDBytes(t, wire.GetAccountId()))
	require.Equal(t, *refusal.KeyEpoch, wire.GetKeyEpoch())
	require.Equal(t, refusal.AttemptID.UUID(), mustUUIDBytes(t, wire.GetAttemptId()))
	require.Equal(t, refusal.MessageID.UUID(), mustUUIDBytes(t, wire.GetMessageId()))
	require.Equal(t, refusal.SignerID.UUID(), mustUUIDBytes(t, wire.GetSignerId()))
	require.Equal(t, refusal.SessionGeneration, wire.GetSessionGeneration())
}

func roundTripHubHello(t *testing.T) {
	t.Helper()

	hubID, signerID := uuid.New(), uuid.New()

	frame := &relayv1.HubFrame{}
	frame.SetHubHello(relayv1.HubHello_builder{
		HubId: hubID[:], SignerId: signerID[:],
		HubIdentityPublicKey: []byte("hub-key"), Nonce: []byte("echoed-challenge"),
		SentAtUnixMs: new(int64(1_700_000_000_000)), ProtocolVersion: new(uint64(protocol.SignerProtocolV2)),
		IdentitySignature: []byte("sig"), SignerName: new("owner"),
		SignerNameStatus:  relayv1.SignerNameStatus_SIGNER_NAME_STATUS_ACCEPTED.Enum(),
		HubReleaseVersion: new("1.4.0"),
		Support: relayv1.SupportStatus_builder{
			State:                relayv1.SupportState_SUPPORT_STATE_UPDATE_AVAILABLE.Enum(),
			LatestRelease:        new("0.11.3"),
			SupportedUntilUnixMs: new(int64(1_800_000_000_000)),
			UpdateRequired:       new(true),
			Reason:               new("patch_required"),
			Detail:               new("apply 0.10.3"),
		}.Build(),
	}.Build())

	decoded, err := decodeHubFrame(frame)
	require.NoError(t, err)
	require.Equal(t, pairing.HubFrameHello, decoded.Kind)

	require.Equal(t, hubID, decoded.Hello.HubID.UUID())
	require.Equal(t, signerID, decoded.Hello.SignerID.UUID())
	require.Equal(t, []byte("hub-key"), decoded.Hello.HubIdentityPublicKey)
	require.Equal(t, []byte("echoed-challenge"), decoded.Hello.Nonce)
	require.Equal(t, int64(1_700_000_000_000), decoded.Hello.SentAtUnixMs)
	require.Equal(t, protocol.SignerProtocolV2, decoded.Hello.ProtocolVersion)
	require.Equal(t, []byte("sig"), decoded.Hello.IdentitySignature)
	require.Equal(t, "owner", decoded.Hello.SignerName)
	require.Equal(t, pairing.SignerNameAccepted, decoded.Hello.SignerNameStatus)
	require.Equal(t, support.Release{Major: 1, Minor: 4, Patch: 0}, decoded.Hello.HubRelease)
	require.Equal(t, support.Status{
		State:                support.StateUpdateAvailable,
		LatestRelease:        support.Release{Major: 0, Minor: 11, Patch: 3},
		SupportedUntilUnixMs: 1_800_000_000_000,
		UpdateRequired:       true,
		Reason:               support.ReasonPatchRequired,
		Detail:               "apply 0.10.3",
	}, decoded.Hello.Support)
}

func roundTripHeartbeatIn(t *testing.T) {
	t.Helper()

	signerID := uuid.New()

	frame := &relayv1.HubFrame{}
	frame.SetHeartbeat(relayv1.Heartbeat_builder{
		SignerId: signerID[:], SessionGeneration: new(uint64(9)), SentAtUnixMs: new(int64(4)),
	}.Build())

	decoded, err := decodeHubFrame(frame)
	require.NoError(t, err)
	require.Equal(t, pairing.HubFrameHeartbeat, decoded.Kind)
	require.Equal(t, signerID, decoded.Heartbeat.SignerID.UUID())
	require.Equal(t, uint64(9), decoded.Heartbeat.SessionGeneration)
	require.Equal(t, int64(4), decoded.Heartbeat.SentAtUnixMs)
}

func roundTripVaultInvitation(t *testing.T) {
	t.Helper()

	frame := &relayv1.HubFrame{}
	frame.SetVaultInvitation(
		relayv1.VaultInvitation_builder{ManifestCanonical: []byte("vault-manifest")}.Build())

	control := decodedControl(t, frame, pairing.ControlVaultInvitation)
	require.Equal(t, []byte("vault-manifest"), control.Canonical)
	require.True(t, control.AccountID.IsZero(), "an invitation names no account")
	require.True(t, control.AttemptID.IsZero(), "an invitation names no attempt")
}

func roundTripAccountManifest(t *testing.T) {
	t.Helper()

	accountID, attemptID := uuid.New(), uuid.New()

	frame := &relayv1.HubFrame{}
	frame.SetAccountManifest(relayv1.AccountManifest_builder{
		AccountId: accountID[:], AttemptId: attemptID[:],
		StartsAtUnixMs: new(int64(100)), ManifestCanonical: []byte("account-manifest"),
		KeyEpoch: new(uint64(0)), AttemptDeadlineUnixMs: new(int64(900)),
	}.Build())

	control := decodedControl(t, frame, pairing.ControlAccountManifest)
	require.Equal(t, []byte("account-manifest"), control.Canonical,
		"the manifest travels whole: the signer checks the vault hash inside it itself")
	require.Equal(t, accountID, control.AccountID.UUID())
	require.Equal(t, attemptID, control.AttemptID.UUID())
	require.Equal(t, uint64(0), control.KeyEpoch)
	require.Equal(t, int64(100), control.StartsAtUnixMs)
	require.Equal(t, int64(900), control.DeadlineUnixMs)
}

// roundTripActivationRequest checks that an announced deadline survives
// protobuf conversion and an absent deadline remains zero for parent-window
// fallback.
func roundTripActivationRequest(t *testing.T) {
	t.Helper()

	attemptID, first, second := uuid.New(), uuid.New(), uuid.New()

	withDeadline := &relayv1.HubFrame{}
	withDeadline.SetActivationRequest(relayv1.ActivationRequest_builder{
		ChallengeCanonical: []byte("challenge"), AttemptId: attemptID[:],
		QuorumSignerIds: [][]byte{first[:], second[:]}, AttemptDeadlineUnixMs: new(int64(99)),
	}.Build())

	control := decodedControl(t, withDeadline, pairing.ControlActivationRequest)
	require.Equal(t, []byte("challenge"), control.Canonical)
	require.Equal(t, attemptID, control.AttemptID.UUID())
	require.Equal(t, []ids.SignerID{ids.SignerID(first), ids.SignerID(second)},
		control.QuorumSignerIDs, "the quorum travels in the Hub's own order")
	require.Equal(t, int64(99), control.DeadlineUnixMs,
		"the attempt's own deadline (relay 0.6.0, gate R) did not reach the same field DKG and signing use")

	noDeadline := &relayv1.HubFrame{}
	noDeadline.SetActivationRequest(relayv1.ActivationRequest_builder{
		ChallengeCanonical: []byte("challenge"), AttemptId: attemptID[:],
	}.Build())

	fallback := decodedControl(t, noDeadline, pairing.ControlActivationRequest)
	require.Equal(t, int64(0), fallback.DeadlineUnixMs,
		"an activation request naming no deadline must decode as none, not as a manufactured value")
}

func roundTripAccountCertificate(t *testing.T) {
	t.Helper()

	frame := &relayv1.HubFrame{}
	frame.SetAccountCertificate(relayv1.AccountCertificate_builder{
		CertificateCanonical: []byte("certificate"),
		Acceptances: []*relayv1.CertificateAcceptance{
			relayv1.CertificateAcceptance_builder{
				Canonical: []byte("acceptance"), IdentitySignature: []byte("sig"),
			}.Build(),
		},
	}.Build())

	control := decodedControl(t, frame, pairing.ControlAccountCertificate)
	require.Equal(t, []byte("certificate"), control.Canonical)
	require.Equal(t, []pairing.SignedArtifact{
		{Canonical: []byte("acceptance"), IdentitySignature: []byte("sig")},
	}, control.Acceptances)
}

func roundTripTransactionDecision(t *testing.T) {
	t.Helper()

	frame := &relayv1.HubFrame{}
	frame.SetTransactionDecisionRequest(
		relayv1.TransactionDecisionRequest_builder{IntentCanonical: []byte("intent")}.Build())

	control := decodedControl(t, frame, pairing.ControlTransactionDecision)
	require.Equal(t, []byte("intent"), control.Canonical)
	require.True(t, control.AttemptID.IsZero(), "a decision request mints no attempt")
}

func roundTripSigningAttempt(t *testing.T) {
	t.Helper()

	attemptID, member := uuid.New(), uuid.New()

	frame := &relayv1.HubFrame{}
	frame.SetSigningAttemptRequest(relayv1.SigningAttemptRequest_builder{
		IntentCanonical: []byte("intent"), AttemptId: attemptID[:],
		QuorumSignerIds: [][]byte{member[:]}, AttemptDeadlineUnixMs: new(int64(77)),
	}.Build())

	control := decodedControl(t, frame, pairing.ControlSigningAttempt)
	require.Equal(t, []byte("intent"), control.Canonical)
	require.Equal(t, attemptID, control.AttemptID.UUID())
	require.Equal(t, []ids.SignerID{ids.SignerID(member)}, control.QuorumSignerIDs)
	require.Equal(t, int64(77), control.DeadlineUnixMs)
}

// A closure names an account and nothing else: no canonical artifact travels
// (the Hub's statement is the frame), no attempt is minted, and the manifest
// hash arrives as the string the Hub compares, not re-encoded.
func roundTripAccountClosed(t *testing.T) {
	t.Helper()

	accountID := uuid.New()

	frame := &relayv1.HubFrame{}
	frame.SetAccountClosed(relayv1.AccountClosed_builder{
		AccountId:           accountID[:],
		AccountManifestHash: []byte("sha256:01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b"),
		Reason:              new("hub_retired_the_account"),
	}.Build())

	control := decodedControl(t, frame, pairing.ControlAccountClosed)
	require.Empty(t, control.Canonical, "a closure carries no canonical artifact")
	require.True(t, control.AttemptID.IsZero(), "a closure mints no attempt")
	require.Equal(t, uint64(0), control.KeyEpoch)
	require.Equal(t, accountID, control.AccountID.UUID())
	require.Equal(t,
		"sha256:01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b",
		control.AccountManifestHash)
	require.Equal(t, "hub_retired_the_account", control.Reason)
}

// roundTripCeremonyAbort proves both halves of the frame's own routing: it
// decodes as pairing.HubFrameCeremonyAbort rather than as a control (it is
// handled inside decodeSessionFrame's own switch, not
// decodeControlAnnouncement's), and it carries no reason -- there is no
// field to lose in the round trip, because the contract never gave it one.
func roundTripCeremonyAbort(t *testing.T) {
	t.Helper()

	attemptID, accountID := uuid.New(), uuid.New()

	frame := &relayv1.HubFrame{}
	frame.SetCeremonyAbort(relayv1.CeremonyAbort_builder{
		AttemptId:           attemptID[:],
		AccountId:           accountID[:],
		AccountManifestHash: []byte("sha256:01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b"),
	}.Build())

	decoded, err := decodeHubFrame(frame)
	require.NoError(t, err)
	require.Equal(t, pairing.HubFrameCeremonyAbort, decoded.Kind)
	require.Equal(t, attemptID, decoded.CeremonyAbort.AttemptID.UUID())
	require.Equal(t, accountID, decoded.CeremonyAbort.AccountID.UUID())
	require.Equal(t,
		"sha256:01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b",
		decoded.CeremonyAbort.AccountManifestHash)
}

func roundTripUpdateRequired(t *testing.T) {
	t.Helper()

	hubID, signerID := uuid.New(), uuid.New()
	nonce := bytes.Repeat([]byte{0x5a}, 32)
	signature := bytes.Repeat([]byte{0x01}, 64)

	frame := &relayv1.HubFrame{}
	frame.SetUpdateRequired(relayv1.UpdateRequired_builder{
		HubId: hubID[:], SignerId: signerID[:], HelloNonce: nonce,
		MinimumRelease: new("0.11.0"), Reason: new("line_expired"), Detail: new("line 0.10 ended"),
		SentAtUnixMs: new(int64(1_700_000_000_000)), IdentitySignature: signature,
	}.Build())

	decoded, err := decodeHubFrame(frame)
	require.NoError(t, err)
	require.Equal(t, pairing.HubFrameUpdateRequired, decoded.Kind)
	require.Equal(t, &pairing.UpdateRequired{
		HubID:             ids.HubID(hubID),
		SignerID:          ids.SignerID(signerID),
		HelloNonce:        nonce,
		MinimumRelease:    support.Release{Major: 0, Minor: 11, Patch: 0},
		Reason:            support.ReasonLineExpired,
		Detail:            "line 0.10 ended",
		SentAtUnixMs:      1_700_000_000_000,
		IdentitySignature: signature,
	}, decoded.UpdateRequired)
}

func roundTripEnvelopeIn(t *testing.T) {
	t.Helper()

	value := fullEnvelope(t)

	frame := &relayv1.HubFrame{}
	frame.SetMpcRelay(relayv1.RelayEnvelope_builder{
		HeaderCanonical: value.HeaderCanonical, Encapsulation: value.Encapsulation,
		Ciphertext: value.Ciphertext, SenderSignature: value.SenderSignature,
		ProtocolVersion:     new(uint64(value.ProtocolVersion)),
		MessageId:           uuidBytes(value.MessageID.UUID()),
		AccountId:           uuidBytes(value.AccountID.UUID()),
		AccountManifestHash: value.AccountManifestHash,
		KeyEpoch:            new(value.KeyEpoch),
		AttemptId:           uuidBytes(value.AttemptID.UUID()),
		Suite:               new(string(value.Suite)),
		SenderSignerId:      uuidBytes(value.SenderSignerID.UUID()),
		RecipientSignerId:   uuidBytes(value.RecipientSignerID.UUID()),
		Round:               new(value.Round), Sequence: new(value.Sequence),
		IssuedAtUnixMs: new(value.IssuedAtUnixMs), ExpiresAtUnixMs: new(value.ExpiresAtUnixMs),
	}.Build())

	decoded, err := decodeHubFrame(frame)
	require.NoError(t, err)
	require.Equal(t, pairing.HubFrameEnvelope, decoded.Kind)
	require.Equal(t, value, *decoded.Envelope)
}

func roundTripRelayStored(t *testing.T) {
	t.Helper()

	messageID, attemptID := uuid.New(), uuid.New()

	frame := &relayv1.HubFrame{}
	frame.SetRelayStored(
		relayv1.RelayStored_builder{MessageId: messageID[:], AttemptId: attemptID[:]}.Build())

	decoded, err := decodeHubFrame(frame)
	require.NoError(t, err)
	require.Equal(t, pairing.HubFrameRelayStored, decoded.Kind)
	require.Equal(t, messageID, decoded.RelayStored.MessageID.UUID())
	require.Equal(t, attemptID, decoded.RelayStored.AttemptID.UUID())
}

func roundTripErrorIn(t *testing.T) {
	t.Helper()

	accountID, attemptID := uuid.New(), uuid.New()
	messageID, signerID := uuid.New(), uuid.New()

	frame := &relayv1.HubFrame{}
	frame.SetProtocolError(relayv1.ProtocolError_builder{
		Code:    relayv1.ProtocolErrorCode_PROTOCOL_ERROR_CODE_STALE_ATTEMPT.Enum(),
		Message: new("PEER-CONTROLLED-TEXT"), ControlResourceId: []byte("resource"),
		AccountId: accountID[:], AttemptId: attemptID[:], MessageId: messageID[:],
		SignerId: signerID[:], KeyEpoch: new(uint64(2)), SessionGeneration: new(uint64(6)),
	}.Build())

	decoded, err := decodeHubFrame(frame)
	require.NoError(t, err)
	require.Equal(t, pairing.HubFrameError, decoded.Kind)

	require.Equal(t, pairing.ErrorStaleAttempt, decoded.Error.Code)
	require.Empty(t, decoded.Error.Message, "the peer's own words must not travel inland")
	require.Equal(t, []byte("resource"), decoded.Error.ControlResourceID)
	require.Equal(t, accountID, decoded.Error.AccountID.UUID())
	require.Equal(t, attemptID, decoded.Error.AttemptID.UUID())
	require.Equal(t, messageID, decoded.Error.MessageID.UUID())
	require.Equal(t, signerID, decoded.Error.SignerID.UUID())
	require.Equal(t, uint64(2), *decoded.Error.KeyEpoch)
	require.Equal(t, uint64(6), decoded.Error.SessionGeneration)
}

// decodedControl decodes one control announcement and checks its class before
// a case looks at what it carries.
func decodedControl(
	t *testing.T, frame *relayv1.HubFrame, class pairing.ControlClass,
) pairing.Control {
	t.Helper()

	decoded, err := decodeHubFrame(frame)
	require.NoError(t, err)
	require.Equal(t, pairing.HubFrameControl, decoded.Kind)
	require.Equal(t, class, decoded.Control.Class)

	return *decoded.Control
}

// fullEnvelope is a relay envelope with every field set to a distinct value,
// so a mapping that dropped or crossed one is caught rather than tolerated.
func fullEnvelope(t *testing.T) pairing.Envelope {
	t.Helper()

	id := uuid.New()

	return pairing.Envelope{
		HeaderCanonical: decodableHeaderBytes(id),
		Encapsulation:   []byte("encapsulation"),
		Ciphertext:      []byte("opaque"),
		SenderSignature: []byte("sender-signature"),
		ProtocolVersion: protocol.SignerProtocolV2,
		MessageID:       ids.MessageID(uuid.New()),
		AccountID:       ids.AccountID(uuid.New()),
		// The prefixed hash form, as bytes: this is a projection of the string
		// inside the signed header, not a second encoding of it.
		AccountManifestHash: []byte("sha256:0000"),
		KeyEpoch:            4,
		AttemptID:           ids.AttemptID(uuid.New()),
		Suite:               protocol.SuiteCBMPCEcdsaMPACv1,
		SenderSignerID:      ids.SignerID(uuid.New()),
		RecipientSignerID:   ids.SignerID(uuid.New()),
		Round:               2,
		Sequence:            3,
		IssuedAtUnixMs:      1_700_000_000_000,
		ExpiresAtUnixMs:     1_700_000_060_000,
	}
}

func uuidBytes(value uuid.UUID) []byte { return value[:] }

func mustUUIDBytes(t *testing.T, raw []byte) uuid.UUID {
	t.Helper()

	value, err := uuid.FromBytes(raw)
	require.NoError(t, err)

	return value
}

// HubHello's field list is pinned as a whole, not just the fields this
// adapter happens to read; signer protocol 2 added the Hub's release and its
// support status, which the decoder reads.
//
// A field ADDED to it is the failure this guards: the Hub would be saying
// something on every handshake that this signer silently drops, and nothing
// else in the repository would go red. The frozen list is compared against the
// generated builder rather than against the decoder, because a field the
// decoder never learned about is exactly the case a decoder-derived list
// cannot see.
func TestHubHelloUnchanged(t *testing.T) {
	t.Parallel()

	frozen := []string{
		"HubIdentityPublicKey",
		"Nonce",
		"SentAtUnixMs",
		"IdentitySignature",
		"ProtocolVersion",
		"HubId",
		"SignerId",
		"SignerName",
		"SignerNameStatus",
		"HubReleaseVersion",
		"Support",
	}

	var declared []string

	for field := range reflect.TypeFor[relayv1.HubHello_builder]().Fields() {
		// The builder's first member is the blank guard the generator adds to
		// stop unkeyed literals; it is not a wire field.
		if field.Name == "_" {
			continue
		}

		declared = append(declared, field.Name)
	}

	require.Equal(t, frozen, declared,
		"HubHello changed; this list is what the decoder reads, so either the contract or this list is wrong")

	// And the case it occupies on the Hub's oneof is still the first one: a
	// renumbering would be a wire break every bit as much as a new field.
	require.Equal(t, 1, int(relayv1.HubFrame_HubHello_case))
}

// --- vault revision frames ---

// hubMarker is a byte string no decoder of this package writes on its own:
// a complaint that contains it has echoed what the Hub sent.
const hubMarker = "HUB-CHOSEN-BYTES"

func wireDecision(tag byte) *relayv1.SignedVaultDecision {
	return relayv1.SignedVaultDecision_builder{
		AcceptanceCanonical: []byte{'a', tag},
		IdentitySignature:   bytes.Repeat([]byte{tag}, 64),
		IdentityPublicKey:   bytes.Repeat([]byte{tag}, 32),
	}.Build()
}

func wireDecisions(count int) []*relayv1.SignedVaultDecision {
	decisions := make([]*relayv1.SignedVaultDecision, 0, count)
	for i := range count {
		decisions = append(decisions, wireDecision(byte(i+1)))
	}

	return decisions
}

func wireVersion(manifest []byte, acceptances int) *relayv1.VaultVersion {
	return relayv1.VaultVersion_builder{
		ManifestCanonical: manifest, Acceptances: wireDecisions(acceptances),
	}.Build()
}

func wireVersions(count int) []*relayv1.VaultVersion {
	versions := make([]*relayv1.VaultVersion, 0, count)
	for i := range count {
		versions = append(versions, wireVersion([]byte{'m', byte(i)}, min(i, accessrule.MaxParticipants)))
	}

	return versions
}

func noticeFrame(notice *relayv1.VaultRevisionNotice) *relayv1.HubFrame {
	frame := &relayv1.HubFrame{}
	frame.SetVaultRevisionNotice(notice)

	return frame
}

func lineageFrame(vaultID []byte, versions []*relayv1.VaultVersion) *relayv1.HubFrame {
	frame := &relayv1.HubFrame{}
	frame.SetVaultLineage(relayv1.VaultLineage_builder{VaultId: vaultID, Versions: versions}.Build())

	return frame
}

func wireOwnDecisions(count int) []*relayv1.VaultAcceptance {
	decisions := make([]*relayv1.VaultAcceptance, 0, count)
	for i := range count {
		decisions = append(decisions, relayv1.VaultAcceptance_builder{
			AcceptanceCanonical: []byte{'o', byte(i), byte(i >> 8)},
			IdentitySignature:   bytes.Repeat([]byte{0x07}, 64),
		}.Build())
	}

	return decisions
}

func ownDecisionsFrame(vaultID []byte, decisions []*relayv1.VaultAcceptance) *relayv1.HubFrame {
	frame := &relayv1.HubFrame{}
	frame.SetOwnDecisions(relayv1.OwnDecisions_builder{VaultId: vaultID, Decisions: decisions}.Build())

	return frame
}

// withUnknownOutcome is a notice carrying an outcome a later contract added:
// a field number this build does not declare, kept by the runtime as unknown.
func withUnknownOutcome(t *testing.T, manifest []byte) *relayv1.VaultRevisionNotice {
	t.Helper()

	raw, err := proto.Marshal(relayv1.VaultRevisionNotice_builder{ManifestCanonical: manifest}.Build())
	require.NoError(t, err)

	raw = protowire.AppendTag(raw, 40, protowire.BytesType)
	raw = protowire.AppendBytes(raw, nil)

	notice := &relayv1.VaultRevisionNotice{}
	require.NoError(t, proto.Unmarshal(raw, notice))
	require.Equal(t, relayv1.VaultRevisionNotice_Outcome_not_set_case, notice.WhichOutcome())

	return notice
}

// Every outcome the contract names decodes to its own word with the decisions
// it carries, and an outcome that is absent or that a later contract added
// decodes to unknown: the frame stays decodable and the reaction decides.
func TestNoticeOutcomesDecode(t *testing.T) {
	t.Parallel()

	manifest := []byte("manifest")

	cases := map[string]struct {
		notice    func(t *testing.T) *relayv1.VaultRevisionNotice
		outcome   pairing.NoticeOutcome
		decisions int
	}{
		"accepted by all": {
			notice: func(*testing.T) *relayv1.VaultRevisionNotice {
				return relayv1.VaultRevisionNotice_builder{
					ManifestCanonical: manifest,
					AcceptedByAll:     relayv1.VaultRevisionAccepted_builder{Acceptances: wireDecisions(3)}.Build(),
				}.Build()
			},
			outcome: pairing.NoticeOutcomeAcceptedByAll, decisions: 3,
		},
		"rejected": {
			notice: func(*testing.T) *relayv1.VaultRevisionNotice {
				return relayv1.VaultRevisionNotice_builder{
					ManifestCanonical: manifest,
					Rejected:          relayv1.VaultRevisionRejected_builder{Rejections: wireDecisions(1)}.Build(),
				}.Build()
			},
			outcome: pairing.NoticeOutcomeRejected, decisions: 1,
		},
		"expired incomplete": {
			notice: func(*testing.T) *relayv1.VaultRevisionNotice {
				return relayv1.VaultRevisionNotice_builder{
					ManifestCanonical: manifest,
					ExpiredIncomplete: relayv1.VaultRevisionExpired_builder{Acceptances: wireDecisions(2)}.Build(),
				}.Build()
			},
			outcome: pairing.NoticeOutcomeExpiredIncomplete, decisions: 2,
		},
		"expired with no acceptance at all": {
			notice: func(*testing.T) *relayv1.VaultRevisionNotice {
				return relayv1.VaultRevisionNotice_builder{
					ManifestCanonical: manifest,
					ExpiredIncomplete: relayv1.VaultRevisionExpired_builder{}.Build(),
				}.Build()
			},
			outcome: pairing.NoticeOutcomeExpiredIncomplete, decisions: 0,
		},
		"client stopped": {
			notice: func(*testing.T) *relayv1.VaultRevisionNotice {
				return relayv1.VaultRevisionNotice_builder{
					ManifestCanonical: manifest, ClientStopped: relayv1.VaultRevisionStopped_builder{}.Build(),
				}.Build()
			},
			outcome: pairing.NoticeOutcomeClientStopped, decisions: 0,
		},
		"proposed": {
			notice: func(*testing.T) *relayv1.VaultRevisionNotice {
				return relayv1.VaultRevisionNotice_builder{
					ManifestCanonical: manifest, Proposed: relayv1.VaultRevisionProposed_builder{}.Build(),
				}.Build()
			},
			outcome: pairing.NoticeOutcomeProposed, decisions: 0,
		},
		"no outcome": {
			notice: func(*testing.T) *relayv1.VaultRevisionNotice {
				return relayv1.VaultRevisionNotice_builder{ManifestCanonical: manifest}.Build()
			},
			outcome: pairing.NoticeOutcomeUnknown, decisions: 0,
		},
		"an outcome a later contract added": {
			notice: func(t *testing.T) *relayv1.VaultRevisionNotice {
				t.Helper()

				return withUnknownOutcome(t, manifest)
			},
			outcome: pairing.NoticeOutcomeUnknown, decisions: 0,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			wire := noticeFrame(tc.notice(t))
			require.NoError(t, protovalidate.Validate(wire), "the fixture must be a frame the contract allows")

			frame, err := decodeHubFrame(wire)
			require.NoError(t, err)
			require.Equal(t, pairing.HubFrameControl, frame.Kind)
			require.Equal(t, pairing.ControlVaultRevisionNotice, frame.Control.Class)
			require.NotNil(t, frame.Control.Notice)
			require.Nil(t, frame.Control.Lineage)
			require.Nil(t, frame.Control.OwnDecisions)

			notice := frame.Control.Notice
			require.Equal(t, tc.outcome, notice.Outcome)
			require.Equal(t, manifest, notice.ManifestCanonical)
			require.Len(t, notice.Decisions, tc.decisions)

			for i, got := range notice.Decisions {
				want := wireDecision(byte(i + 1))
				require.Equal(t, want.GetAcceptanceCanonical(), got.Acceptance.Canonical)
				require.Equal(t, want.GetIdentitySignature(), got.Acceptance.IdentitySignature)
				require.Equal(t, want.GetIdentityPublicKey(), got.IdentityPublicKey)
			}
		})
	}
}

// A lineage and an own-decision list carry every byte they were sent, in
// order, and the vault they name.
func TestALineageAndOwnDecisionsDecodeWhole(t *testing.T) {
	t.Parallel()

	vaultID := uuid.New()

	frame, err := decodeHubFrame(lineageFrame(vaultID[:], wireVersions(3)))
	require.NoError(t, err)
	require.Equal(t, pairing.ControlVaultLineage, frame.Control.Class)
	require.Nil(t, frame.Control.Notice)
	require.Nil(t, frame.Control.OwnDecisions)

	lineage := frame.Control.Lineage
	require.Equal(t, ids.VaultID(vaultID), lineage.VaultID)
	require.Len(t, lineage.Versions, 3)

	for i, version := range lineage.Versions {
		require.Equal(t, []byte{'m', byte(i)}, version.ManifestCanonical)
		require.Len(t, version.Acceptances, i)
	}

	require.Equal(t, wireDecision(1).GetIdentityPublicKey(), lineage.Versions[2].Acceptances[0].IdentityPublicKey)

	frame, err = decodeHubFrame(ownDecisionsFrame(vaultID[:], wireOwnDecisions(2)))
	require.NoError(t, err)
	require.Equal(t, pairing.ControlOwnDecisions, frame.Control.Class)
	require.Nil(t, frame.Control.Lineage)

	own := frame.Control.OwnDecisions
	require.Equal(t, ids.VaultID(vaultID), own.VaultID)
	require.Equal(t, []pairing.SignedArtifact{
		{Canonical: []byte{'o', 0, 0}, IdentitySignature: bytes.Repeat([]byte{0x07}, 64)},
		{Canonical: []byte{'o', 1, 0}, IdentitySignature: bytes.Repeat([]byte{0x07}, 64)},
	}, own.Decisions)
}

// The contract accepts a vault id of sixteen zero bytes, which names no vault
// at all; this signer refuses it, and an absent one, as undecodable.
func TestANilVaultIdIsUndecodable(t *testing.T) {
	t.Parallel()

	nilID := make([]byte, 16)
	lineage, own := pairing.ControlVaultLineage, pairing.ControlOwnDecisions

	cases := map[string]struct {
		wire  *relayv1.HubFrame
		class pairing.ControlClass
		// valid says whether the contract's own rules accept the frame: the
		// all-zero id passes them, so the decoder is the only guard there.
		valid bool
	}{
		"a lineage of the nil vault": {lineageFrame(nilID, wireVersions(1)), lineage, true},
		"a lineage naming no vault":  {lineageFrame(nil, wireVersions(1)), lineage, false},
		"a lineage with a fifteen-byte vault": {
			lineageFrame(nilID[:15], wireVersions(1)), lineage, false,
		},
		"own decisions of the nil vault": {ownDecisionsFrame(nilID, wireOwnDecisions(1)), own, true},
		"own decisions naming no vault":  {ownDecisionsFrame(nil, wireOwnDecisions(1)), own, false},
		"own decisions with a seventeen-byte vault": {
			ownDecisionsFrame(append(bytes.Clone(nilID), 1), wireOwnDecisions(1)), own, false,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tc.valid, protovalidate.Validate(tc.wire) == nil)

			frame, err := decodeHubFrame(tc.wire)
			requireUndecodableControl(t, frame, err, tc.class)
		})
	}
}

// requireUndecodableControl asserts the whole contract of a refused vault
// frame: the session's own undecodable sentinel, the class kept so the
// session can scope its answer, and nothing of the payload carried inland.
func requireUndecodableControl(t *testing.T, frame pairing.HubFrame, err error, class pairing.ControlClass) {
	t.Helper()

	require.ErrorIs(t, err, pairing.ErrUndecodableFrame)
	require.NotErrorIs(t, err, pairing.ErrUnmappableFrame, "a refused vault frame must not end the process")
	require.NotContains(t, err.Error(), hubMarker, "the complaint echoes bytes the Hub chose")
	require.Equal(t, pairing.HubFrameControl, frame.Kind)
	require.NotNil(t, frame.Control)
	require.Equal(t, class, frame.Control.Class)
	require.Nil(t, frame.Control.Notice, "a refused frame must not be half-decoded")
	require.Nil(t, frame.Control.Lineage, "a refused frame must not be half-decoded")
	require.Nil(t, frame.Control.OwnDecisions, "a refused frame must not be half-decoded")
}

// Counts at each bound decode and one past each bound do not; so do empty
// required fields, over-long artifacts, fixed-size fields of another size and
// nested messages that are present but empty. Every refusal keeps its class,
// echoes nothing and carries nothing inland, and none of them panics.
func TestHostileVaultFramesAreRefusedWhole(t *testing.T) {
	t.Parallel()

	cases := map[string]hostileCase{}
	for _, group := range []map[string]hostileCase{hostileNotices(), hostileLineages(), hostileOwnDecisions()} {
		maps.Copy(cases, group)
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var (
				frame pairing.HubFrame
				err   error
			)

			require.NotPanics(t, func() { frame, err = decodeHubFrame(tc.wire) })

			if tc.decode {
				require.NoError(t, err)
				require.Equal(t, tc.class, frame.Control.Class)

				return
			}

			requireUndecodableControl(t, frame, err, tc.class)
		})
	}
}

// hostileCase is one frame and whether this signer decodes it.
type hostileCase struct {
	wire   *relayv1.HubFrame
	class  pairing.ControlClass
	decode bool
}

func kept(class pairing.ControlClass, wire *relayv1.HubFrame) hostileCase {
	return hostileCase{wire: wire, class: class, decode: true}
}

func refused(class pairing.ControlClass, wire *relayv1.HubFrame) hostileCase {
	return hostileCase{wire: wire, class: class, decode: false}
}

// overLong is one byte past bound, ending in bytes the Hub chose, so a
// complaint that echoed them would show.
func overLong(bound int, fill byte) []byte {
	return append(bytes.Repeat([]byte{fill}, bound+1-len(hubMarker)), hubMarker...)
}

// editedDecision is a well-formed decision with one field changed.
func editedDecision(change func(*relayv1.SignedVaultDecision)) *relayv1.SignedVaultDecision {
	decision := wireDecision(9)
	change(decision)

	return decision
}

func outcomeNotice(
	outcome func(*relayv1.VaultRevisionNotice_builder, []*relayv1.SignedVaultDecision),
) func(...*relayv1.SignedVaultDecision) *relayv1.HubFrame {
	return func(decisions ...*relayv1.SignedVaultDecision) *relayv1.HubFrame {
		builder := relayv1.VaultRevisionNotice_builder{ManifestCanonical: []byte("manifest")}
		outcome(&builder, decisions)

		return noticeFrame(builder.Build())
	}
}

func hostileNotices() map[string]hostileCase {
	notice := pairing.ControlVaultRevisionNotice
	participants := accessrule.MaxParticipants
	manifest := func(raw []byte) *relayv1.HubFrame {
		return noticeFrame(relayv1.VaultRevisionNotice_builder{ManifestCanonical: raw}.Build())
	}

	accepted := outcomeNotice(func(b *relayv1.VaultRevisionNotice_builder, d []*relayv1.SignedVaultDecision) {
		b.AcceptedByAll = relayv1.VaultRevisionAccepted_builder{Acceptances: d}.Build()
	})
	rejected := outcomeNotice(func(b *relayv1.VaultRevisionNotice_builder, d []*relayv1.SignedVaultDecision) {
		b.Rejected = relayv1.VaultRevisionRejected_builder{Rejections: d}.Build()
	})
	expired := outcomeNotice(func(b *relayv1.VaultRevisionNotice_builder, d []*relayv1.SignedVaultDecision) {
		b.ExpiredIncomplete = relayv1.VaultRevisionExpired_builder{Acceptances: d}.Build()
	})
	rejectedWith := func(change func(*relayv1.SignedVaultDecision)) *relayv1.HubFrame {
		return rejected(editedDecision(change))
	}

	return map[string]hostileCase{
		"an empty notice":                refused(notice, noticeFrame(&relayv1.VaultRevisionNotice{})),
		"a notice manifest at its bound": kept(notice, manifest(make([]byte, vault.MaxManifestCanonicalBytes))),
		"a notice manifest past its bound": refused(notice,
			manifest(overLong(vault.MaxManifestCanonicalBytes, 'm'))),
		"acceptances by every participant":      kept(notice, accepted(wireDecisions(participants)...)),
		"more acceptances than participants":    refused(notice, accepted(wireDecisions(participants+1)...)),
		"acceptances by fewer than two":         refused(notice, accepted(wireDecisions(1)...)),
		"an accepted outcome present but empty": refused(notice, accepted()),
		"rejections by every participant":       kept(notice, rejected(wireDecisions(participants)...)),
		"more rejections than participants":     refused(notice, rejected(wireDecisions(participants+1)...)),
		"a rejected outcome with no rejection":  refused(notice, rejected()),
		"an expiry short of one participant":    kept(notice, expired(wireDecisions(participants-1)...)),
		"an expiry with every participant's":    refused(notice, expired(wireDecisions(participants)...)),
		"a decision artifact at its bound": kept(notice, rejectedWith(func(d *relayv1.SignedVaultDecision) {
			d.SetAcceptanceCanonical(make([]byte, vault.MaxDecisionCanonicalBytes))
		})),
		"a decision artifact past its bound": refused(notice, rejectedWith(func(d *relayv1.SignedVaultDecision) {
			d.SetAcceptanceCanonical(overLong(vault.MaxDecisionCanonicalBytes, 'd'))
		})),
		"a decision with no artifact": refused(notice, rejectedWith(func(d *relayv1.SignedVaultDecision) {
			d.ClearAcceptanceCanonical()
		})),
		"a decision with a short signature": refused(notice, rejectedWith(func(d *relayv1.SignedVaultDecision) {
			d.SetIdentitySignature(make([]byte, 63))
		})),
		"a decision with a long signature": refused(notice, rejectedWith(func(d *relayv1.SignedVaultDecision) {
			d.SetIdentitySignature(make([]byte, 65))
		})),
		"a decision with no key": refused(notice, rejectedWith(func(d *relayv1.SignedVaultDecision) {
			d.ClearIdentityPublicKey()
		})),
		"a decision with a long key": refused(notice, rejectedWith(func(d *relayv1.SignedVaultDecision) {
			d.SetIdentityPublicKey(make([]byte, 33))
		})),
		"a decision present but empty":     refused(notice, rejected(&relayv1.SignedVaultDecision{})),
		"a decision that is a nil element": refused(notice, rejected(nil)),
		"a decision beside a nil element":  refused(notice, accepted(wireDecision(1), nil)),
	}
}

func hostileLineages() map[string]hostileCase {
	lineage := pairing.ControlVaultLineage
	vaultID := uuid.New()
	versions := func(listed ...*relayv1.VaultVersion) *relayv1.HubFrame { return lineageFrame(vaultID[:], listed) }
	longest := artifacts.MaxLineageLength
	participants := accessrule.MaxParticipants
	shortKey := relayv1.VaultVersion_builder{
		ManifestCanonical: []byte("m"),
		Acceptances: []*relayv1.SignedVaultDecision{
			editedDecision(func(d *relayv1.SignedVaultDecision) { d.SetIdentityPublicKey(make([]byte, 31)) }),
		},
	}.Build()

	return map[string]hostileCase{
		"an empty lineage":                refused(lineage, lineageFrame(nil, nil)),
		"a lineage with no version":       refused(lineage, versions()),
		"a lineage of the longest length": kept(lineage, lineageFrame(vaultID[:], wireVersions(longest))),
		"a lineage one version too long":  refused(lineage, lineageFrame(vaultID[:], wireVersions(longest+1))),
		"a version with no manifest":      refused(lineage, versions(wireVersion(nil, 0))),
		"a version present but empty":     refused(lineage, versions(&relayv1.VaultVersion{})),
		"a version that is a nil element": refused(lineage, versions(nil)),
		"a version manifest at its bound": kept(lineage,
			versions(wireVersion(make([]byte, vault.MaxManifestCanonicalBytes), 0))),
		"a version manifest past its bound": refused(lineage,
			versions(wireVersion(overLong(vault.MaxManifestCanonicalBytes, 'm'), 0))),
		"a version accepted by every participant": kept(lineage, versions(wireVersion([]byte("m"), participants))),
		"a version with one acceptance too many":  refused(lineage, versions(wireVersion([]byte("m"), participants+1))),
		"a version acceptance with a short key":   refused(lineage, versions(shortKey)),
	}
}

func hostileOwnDecisions() map[string]hostileCase {
	own := pairing.ControlOwnDecisions
	vaultID := uuid.New()
	one := func(canonical, signature []byte) *relayv1.HubFrame {
		return ownDecisionsFrame(vaultID[:], []*relayv1.VaultAcceptance{relayv1.VaultAcceptance_builder{
			AcceptanceCanonical: canonical, IdentitySignature: signature,
		}.Build()})
	}
	signature := make([]byte, 64)

	return map[string]hostileCase{
		"an empty own-decision list":   refused(own, ownDecisionsFrame(nil, nil)),
		"an own-decision list of none": kept(own, ownDecisionsFrame(vaultID[:], nil)),
		"the most own decisions": kept(own,
			ownDecisionsFrame(vaultID[:], wireOwnDecisions(vault.MaxOwnDecisions))),
		"one own decision too many": refused(own,
			ownDecisionsFrame(vaultID[:], wireOwnDecisions(vault.MaxOwnDecisions+1))),
		"an own decision at its bound":   kept(own, one(make([]byte, vault.MaxDecisionCanonicalBytes), signature)),
		"an own decision past its bound": refused(own, one(overLong(vault.MaxDecisionCanonicalBytes, 'd'), signature)),
		"an own decision with no bytes":  refused(own, one(nil, signature)),
		"an own decision unsigned":       refused(own, one([]byte("d"), nil)),
		"an own decision short-signed":   refused(own, one([]byte("d"), make([]byte, 63))),
		"an own decision as a nil element": refused(own,
			ownDecisionsFrame(vaultID[:], []*relayv1.VaultAcceptance{nil})),
	}
}

// A frame the contract's own rules refuse reaches the decoder through the
// refusal path too, and leaves it refused whole: the decoder's bounds are not
// a second opinion the session may lose.
func TestAVaultFrameOutsideTheContractIsRefusedWhole(t *testing.T) {
	t.Parallel()

	vaultID := uuid.New()

	cases := map[string]struct {
		wire *relayv1.HubFrame
		// decodable says the decoder alone would accept the frame: only the
		// contract's own validation refuses it.
		decodable bool
	}{
		"a lineage one version too long": {
			lineageFrame(vaultID[:], wireVersions(artifacts.MaxLineageLength+1)), false,
		},
		"an empty notice":               {noticeFrame(&relayv1.VaultRevisionNotice{}), false},
		"own decisions naming no vault": {ownDecisionsFrame(nil, nil), false},
		"own decisions with an empty recovery key": {
			withRecoveryKeys(vaultID, recoveryKey(nil, make([]byte, 64))), true,
		},
		"own decisions with a recovery key signed short": {
			withRecoveryKeys(vaultID, recoveryKey([]byte("key"), make([]byte, 63))), true,
		},
		"own decisions with more recovery keys than the contract allows": {
			withRecoveryKeys(vaultID, recoveryKeys(vault.MaxOwnDecisions+1)...), true,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			require.Error(t, protovalidate.Validate(tc.wire))

			_, decodeErr := decodeHubFrame(tc.wire)
			require.Equal(t, tc.decodable, decodeErr == nil, "the fixture is not the shape its name says")

			frame, err := refuseInvalid(tc.wire)
			require.ErrorIs(t, err, pairing.ErrUndecodableFrame)
			require.Equal(t, pairing.HubFrameControl, frame.Kind)
			require.Nil(t, frame.Control.Notice, "a frame outside the contract carried its notice inland")
			require.Nil(t, frame.Control.Lineage, "a frame outside the contract carried its lineage inland")
			require.Nil(t, frame.Control.OwnDecisions, "a frame outside the contract carried its decisions inland")
		})
	}
}

// withRecoveryKeys is a well-formed own-decision list of one vault beside the
// given recovery key announcements, which this signer's decoder does not read.
func withRecoveryKeys(vaultID uuid.UUID, keys ...*relayv1.RecoveryKeyAnnouncement) *relayv1.HubFrame {
	frame := &relayv1.HubFrame{}
	frame.SetOwnDecisions(relayv1.OwnDecisions_builder{
		VaultId: vaultID[:], Decisions: wireOwnDecisions(2), RecoveryKeys: keys,
	}.Build())

	return frame
}

func recoveryKey(canonical, signature []byte) *relayv1.RecoveryKeyAnnouncement {
	return relayv1.RecoveryKeyAnnouncement_builder{Canonical: canonical, IdentitySignature: signature}.Build()
}

func recoveryKeys(count int) []*relayv1.RecoveryKeyAnnouncement {
	keys := make([]*relayv1.RecoveryKeyAnnouncement, 0, count)
	for range count {
		keys = append(keys, recoveryKey([]byte("key"), make([]byte, 64)))
	}

	return keys
}

func signedDecision(tag byte) pairing.SignedVaultDecision {
	return pairing.SignedVaultDecision{
		Acceptance: pairing.SignedArtifact{
			Canonical: []byte{'a', tag}, IdentitySignature: bytes.Repeat([]byte{tag}, 64),
		},
		IdentityPublicKey: bytes.Repeat([]byte{tag}, 32),
	}
}

// The two frames this signer sends about its vaults encode to what the
// contract allows, and every byte survives the trip.
func TestLineageRequestAndConflictReportEncode(t *testing.T) {
	t.Parallel()

	vaultID := ids.VaultID(uuid.New())

	wire, err := encodeSignerFrame(pairing.SignerFrame{
		Kind:           pairing.SignerFrameVaultLineageRequest,
		LineageRequest: &pairing.VaultLineageRequest{VaultID: vaultID},
	}, testBackends())
	require.NoError(t, err)
	require.NoError(t, protovalidate.Validate(wire))
	require.Equal(t, relayv1.SignerFrame_VaultLineageRequest_case, wire.WhichPayload())

	sent := vaultID.UUID()
	require.Equal(t, sent[:], wire.GetVaultLineageRequest().GetVaultId())

	report := pairing.VaultConflictReport{
		Own: pairing.VaultVersionFrame{
			ManifestCanonical: []byte("own"),
			Acceptances:       []pairing.SignedVaultDecision{signedDecision(1), signedDecision(2)},
		},
		Conflicting: pairing.VaultVersionFrame{
			ManifestCanonical: []byte("conflicting"),
			Acceptances:       []pairing.SignedVaultDecision{signedDecision(3), signedDecision(4), signedDecision(5)},
		},
	}

	wire, err = encodeSignerFrame(pairing.SignerFrame{
		Kind: pairing.SignerFrameVaultConflictReport, ConflictReport: &report,
	}, testBackends())
	require.NoError(t, err)
	require.NoError(t, protovalidate.Validate(wire))
	require.Equal(t, relayv1.SignerFrame_VaultConflictReport_case, wire.WhichPayload())

	// Through the bytes, as the Hub reads them.
	raw, err := proto.Marshal(wire)
	require.NoError(t, err)

	read := &relayv1.SignerFrame{}
	require.NoError(t, proto.Unmarshal(raw, read))

	got := read.GetVaultConflictReport()
	for _, side := range []struct {
		want pairing.VaultVersionFrame
		got  *relayv1.VaultVersion
	}{{report.Own, got.GetOwnVersion()}, {report.Conflicting, got.GetConflictingVersion()}} {
		require.Equal(t, side.want.ManifestCanonical, side.got.GetManifestCanonical())
		require.Len(t, side.got.GetAcceptances(), len(side.want.Acceptances))

		for i, decision := range side.got.GetAcceptances() {
			require.Equal(t, side.want.Acceptances[i].Acceptance.Canonical, decision.GetAcceptanceCanonical())
			require.Equal(t, side.want.Acceptances[i].Acceptance.IdentitySignature, decision.GetIdentitySignature())
			require.Equal(t, side.want.Acceptances[i].IdentityPublicKey, decision.GetIdentityPublicKey())
		}
	}
}

// A request or report the contract would refuse is never put on the wire:
// the mapping says so locally instead.
func TestAnIncompleteLineageRequestOrConflictReportIsNotSent(t *testing.T) {
	t.Parallel()

	complete := pairing.VaultVersionFrame{
		ManifestCanonical: []byte("m"), Acceptances: []pairing.SignedVaultDecision{signedDecision(1)},
	}

	cases := map[string]pairing.SignerFrame{
		"a request with no request": {Kind: pairing.SignerFrameVaultLineageRequest},
		"a request for the nil vault": {
			Kind: pairing.SignerFrameVaultLineageRequest, LineageRequest: &pairing.VaultLineageRequest{},
		},
		"a report with no report": {Kind: pairing.SignerFrameVaultConflictReport},
		"a report with no own manifest": {
			Kind: pairing.SignerFrameVaultConflictReport,
			ConflictReport: &pairing.VaultConflictReport{
				Own: pairing.VaultVersionFrame{}, Conflicting: complete,
			},
		},
		"a report with an unsigned acceptance": {
			Kind: pairing.SignerFrameVaultConflictReport,
			ConflictReport: &pairing.VaultConflictReport{
				Own: complete,
				Conflicting: pairing.VaultVersionFrame{
					ManifestCanonical: []byte("c"),
					Acceptances: []pairing.SignedVaultDecision{{
						Acceptance: pairing.SignedArtifact{Canonical: []byte("a")}, IdentityPublicKey: make([]byte, 32),
					}},
				},
			},
		},
	}

	for name, frame := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := encodeSignerFrame(frame, testBackends())
			require.ErrorIs(t, err, pairing.ErrUnmappableFrame)
		})
	}
}

// framePlane is what this build does with one payload the relay contract
// declares for a hub frame.
type framePlane string

const (
	// planeHandled payloads have handlers that predate later vault versions.
	planeHandled framePlane = "handled"
	// planeRevision payloads are the ones announcing later vault versions
	// makes a hub send: each must reach the later-version path.
	planeRevision framePlane = "revision"
	// planeBackup payloads are the rounds of share backups: each must reach
	// the backup plane.
	planeBackup framePlane = "backup"
	// planeRestore payloads are the frames of restores of seats: each must
	// reach the transfers through the backup plane.
	planeRestore framePlane = "restore"
	// planeUnsupported payloads belong to work this build does not do: they
	// decode as unknown, the session answers them as unsupported, and the
	// hello promises none of them.
	planeUnsupported framePlane = "unsupported"
)

// hubFramePlanes sorts every payload the contract declares. A payload the
// contract adds later is missing here, and the tests below fail until it is
// placed: a capability is a promise, and a frame it brings must not arrive
// unhandled.
func hubFramePlanes() map[protoreflect.Name]framePlane {
	return map[protoreflect.Name]framePlane{
		"hub_hello":                    planeHandled,
		"heartbeat":                    planeHandled,
		"account_manifest":             planeHandled,
		"mpc_relay":                    planeHandled,
		"activation_request":           planeHandled,
		"account_certificate":          planeHandled,
		"protocol_error":               planeHandled,
		"relay_stored":                 planeHandled,
		"transaction_decision_request": planeHandled,
		"signing_attempt_request":      planeHandled,
		"account_closed":               planeHandled,
		"ceremony_abort":               planeHandled,
		"signer_bundle_result":         planeHandled,
		"update_required":              planeHandled,
		"vault_invitation":             planeRevision,
		"vault_revision_notice":        planeRevision,
		"vault_lineage":                planeRevision,
		"own_decisions":                planeRevision,
		"backup_inventory_request":     planeUnsupported,
		"backup_round_start":           planeBackup,
		"share_backups":                planeBackup,
		"share_restore_request":        planeRestore,
		"share_restore_bundle":         planeRestore,
		"backup_round_result":          planeBackup,
	}
}

// payloadsOf is the payloads of one plane, each checked to be placed.
func payloadsOf(t *testing.T, plane framePlane) []protoreflect.FieldDescriptor {
	t.Helper()

	declared := relaytest.HubFramePayloads(t)
	planes := hubFramePlanes()
	require.Len(t, planes, len(declared), "a payload is placed that the contract does not declare")

	var matching []protoreflect.FieldDescriptor

	for _, field := range declared {
		placed, ok := planes[field.Name()]
		require.True(t, ok, "the contract's payload %s is not placed: decide what this build does with it",
			field.Name())

		if placed == plane {
			matching = append(matching, field)
		}
	}

	return matching
}

// Announcing later vault versions makes a hub send four payloads: a proposal
// of a later version, a notice of where one stands, a vault's lineage and the
// node's own decisions. Each one is decoded and reaches the later-version
// path through the worker's own dispatch -- not a stub, not a refusal.
func TestEveryRevisionFrameHasAHandler(t *testing.T) {
	t.Parallel()

	vaultID := uuid.Must(uuid.NewV7())

	frames := map[protoreflect.Name]struct {
		build func(t *testing.T) *relayv1.HubFrame
		want  string
	}{
		"vault_invitation": {
			build: func(t *testing.T) *relayv1.HubFrame {
				t.Helper()

				frame := &relayv1.HubFrame{}
				frame.SetVaultInvitation(relayv1.VaultInvitation_builder{
					ManifestCanonical: laterVaultManifest(t, vaultID).Canonical(),
				}.Build())

				return frame
			},
			want: "Invited",
		},
		"vault_revision_notice": {
			build: func(t *testing.T) *relayv1.HubFrame {
				t.Helper()

				return noticeFrame(relayv1.VaultRevisionNotice_builder{
					ManifestCanonical: laterVaultManifest(t, vaultID).Canonical(),
					ClientStopped:     relayv1.VaultRevisionStopped_builder{}.Build(),
				}.Build())
			},
			want: "Notice",
		},
		"vault_lineage": {
			build: func(t *testing.T) *relayv1.HubFrame {
				t.Helper()

				return lineageFrame(vaultID[:], []*relayv1.VaultVersion{
					wireVersion(laterVaultManifest(t, vaultID).Canonical(), 0),
				})
			},
			want: "Lineage",
		},
		"own_decisions": {
			build: func(*testing.T) *relayv1.HubFrame { return ownDecisionsFrame(vaultID[:], wireOwnDecisions(1)) },
			want:  "OwnDecisions",
		},
	}

	revision := payloadsOf(t, planeRevision)
	require.Len(t, frames, len(revision), "a revision payload has no case here")

	for _, field := range revision {
		tc, ok := frames[field.Name()]
		require.True(t, ok, "the revision payload %s has no case here", field.Name())

		t.Run(string(field.Name()), func(t *testing.T) {
			t.Parallel()

			wire := tc.build(t)
			require.Equal(t, field.Number(), wire.ProtoReflect().WhichOneof(field.ContainingOneof()).Number())

			decoded, err := decodeHubFrame(wire)
			require.NoError(t, err)
			require.Equal(t, pairing.HubFrameControl, decoded.Kind, "the payload was not decoded as a control")

			versions := &recordingVersions{}
			worker := workersannouncementresponder.New(workersannouncementresponder.Dependencies{Versions: versions})

			_, err = worker.Announce(t.Context(), *decoded.Control, nil)
			require.NoError(t, err)
			require.Equal(t, []string{tc.want}, versions.calls, "the payload did not reach the later-version path")
		})
	}
}

// The contract already declares the backup inventory request. This build
// does not handle it: read off the wire, empty or breaking the contract's own
// rules, it is a frame it does not know, which the session answers as
// unsupported. Read through Stream.Recv over the contract's own server, so
// the validation in front of the decoder is part of what is checked.
func TestTheBackupInventoryRequestStaysUnsupported(t *testing.T) {
	t.Parallel()

	unsupported := payloadsOf(t, planeUnsupported)
	require.NotEmpty(t, unsupported)

	stream, relay := connectedStream(t)

	for _, field := range unsupported {
		for shape, wire := range map[string]*relayv1.HubFrame{
			"empty":         relaytest.EmptyPayload(t, field),
			"rule-breaking": relaytest.RuleBreakingPayload(t, field),
		} {
			require.Error(t, protovalidate.Validate(wire), "%s %s keeps the contract's rules", shape, field.Name())

			relay.Send(t, wire)

			decoded, err := stream.Recv()
			require.NoError(t, err, "%s %s", shape, field.Name())
			require.Equal(t, pairing.HubFrameUnknown, decoded.Kind, "%s %s", shape, field.Name())
		}
	}
}

// The three backup round payloads a hub sends are decoded and each reaches
// its own stage of the backup rounds through the backup plane: read through
// Stream.Recv over the contract's own server, so the validation in front of
// the decoder is part of what is checked.
func TestEveryBackupFrameHasAHandler(t *testing.T) {
	t.Parallel()

	id := newBackupIDs()

	frames := map[protoreflect.Name]struct {
		wire *relayv1.HubFrame
		want string
	}{
		"backup_round_start": {
			wire: roundStartFrame(id, []*relayv1.RecoveryKeyAnnouncement{
				wireRecoveryKey([]byte("key one"), 1), wireRecoveryKey([]byte("key two"), 2),
			}, wireCertificate()),
			want: "Start",
		},
		"share_backups": {
			wire: shareBackupsFrame(id, []*relayv1.ShareBackup{wireShareBackup([]byte("copy"), 3)}),
			want: "Verify",
		},
		"backup_round_result": {
			wire: roundResultFrame(id, []*relayv1.SignedBackupAttestation{
				wireAttestation([]byte("one"), 4), wireAttestation([]byte("two"), 5),
			}),
			want: "Confirm",
		},
	}

	planed := payloadsOf(t, planeBackup)
	require.Len(t, frames, len(planed), "a backup payload has no case here")

	stream, relay := connectedStream(t)

	for _, field := range planed {
		tc, ok := frames[field.Name()]
		require.True(t, ok, "the backup payload %s has no case here", field.Name())
		require.Equal(t, field.Number(), tc.wire.ProtoReflect().WhichOneof(field.ContainingOneof()).Number())

		relay.Send(t, tc.wire)

		decoded, err := stream.Recv()
		require.NoError(t, err, "%s", field.Name())
		require.Equal(t, pairing.HubFrameBackup, decoded.Kind, "%s was not decoded as a backup frame", field.Name())

		rounds := &recordingRounds{}
		plane := workersannouncementresponder.NewBackupPlane(workersannouncementresponder.BackupPlaneParams{
			Announced: true, Rounds: rounds, Keys: nil,
		})

		_, _, err = plane.Attach(workersannouncementresponder.Link{}).Handle(t.Context(), *decoded.Backup)
		require.NoError(t, err)
		require.Equal(t, []string{tc.want}, rounds.calls, "%s did not reach its stage", field.Name())
	}
}

// The two restore payloads a hub sends are decoded and each reaches the
// transfers through the backup plane of a build that announces share
// restore: the request the issuer, the bundle the restorer. Read through
// Stream.Recv over the contract's own server, so the validation in front of
// the decoder is part of what is checked.
func TestEveryRestoreFrameReachesTheTransfers(t *testing.T) {
	t.Parallel()

	id := newRestoreIDs()
	manifest := []byte("manifest")

	frames := map[protoreflect.Name]struct {
		wire *relayv1.HubFrame
		want string
	}{
		"share_restore_request": {wire: restoreRequestFrame(id, manifest, nil), want: "Issue"},
		"share_restore_bundle": {
			wire: restoreBundleFrame(id, manifest, wireShareBackup([]byte("copy"), 3),
				[]*relayv1.ShareRestorePart{wireRestorePart([]byte("part"), 4)},
				[]*relayv1.RecoveryKeyAnnouncement{
					wireRecoveryKey([]byte("key one"), 1), wireRecoveryKey([]byte("key two"), 2),
				}),
			want: "Restore",
		},
	}

	planed := payloadsOf(t, planeRestore)
	require.Len(t, frames, len(planed), "a restore payload has no case here")

	stream, relay := connectedStream(t)

	for _, field := range planed {
		tc, ok := frames[field.Name()]
		require.True(t, ok, "the restore payload %s has no case here", field.Name())
		require.Equal(t, field.Number(), tc.wire.ProtoReflect().WhichOneof(field.ContainingOneof()).Number())
		require.NoError(t, protovalidate.Validate(tc.wire), "%s breaks the contract", field.Name())

		relay.Send(t, tc.wire)

		decoded, err := stream.Recv()
		require.NoError(t, err, "%s", field.Name())
		require.Equal(t, pairing.HubFrameBackup, decoded.Kind, "%s was not decoded as a backup frame", field.Name())

		restores := &recordingRestores{}
		plane := workersannouncementresponder.NewBackupPlane(workersannouncementresponder.BackupPlaneParams{
			Announced: true, Restore: true, Rounds: &recordingRounds{}, Keys: nil, Restores: restores,
		})

		_, _, err = plane.Attach(workersannouncementresponder.Link{}).Handle(t.Context(), *decoded.Backup)
		require.NoError(t, err)
		require.Equal(t, []string{tc.want}, restores.calls, "%s did not reach the transfers", field.Name())
	}
}

// recordingRestores is the transfers' restores as the plane sees them,
// keeping the name of every call a frame reached.
type recordingRestores struct {
	calls []string
}

func (r *recordingRestores) Issue(
	context.Context, pairing.RestoreRequest, workersannouncementresponder.Directory,
) (transfer.Outcome, error) {
	r.calls = append(r.calls, "Issue")

	return transfer.Outcome{}, nil
}

func (r *recordingRestores) Restore(context.Context, pairing.RestoreBundle) (transfer.Outcome, error) {
	r.calls = append(r.calls, "Restore")

	return transfer.Outcome{}, nil
}

// recordingRounds is the backup rounds as the plane sees them, keeping the
// name of every stage a frame reached.
type recordingRounds struct {
	calls []string
}

func (r *recordingRounds) Start(context.Context, pairing.BackupFrame) (backup.Outcome, error) {
	r.calls = append(r.calls, "Start")

	return backup.Outcome{}, nil
}

func (r *recordingRounds) Verify(context.Context, pairing.BackupFrame) (backup.Outcome, error) {
	r.calls = append(r.calls, "Verify")

	return backup.Outcome{}, nil
}

func (r *recordingRounds) Confirm(context.Context, pairing.BackupFrame) (backup.Outcome, error) {
	r.calls = append(r.calls, "Confirm")

	return backup.Outcome{}, nil
}

// Whatever payload the Hub sends after the handshake, breaking the contract's
// rules, the read never reports the unmappable sentinel: a frame of a class
// this build handles keeps its kind and reports the undecodable one, which the
// session refuses and reads on, and nothing of a refused session frame's
// payload travels inland.
func TestNoFrameTheHubSendsReadsAsOutsideTheContract(t *testing.T) {
	t.Parallel()

	stream, relay := connectedStream(t)
	refused := make(map[pairing.HubFrameKind]bool)

	for _, field := range relaytest.HubFramePayloads(t) {
		wire := relaytest.RuleBreakingPayload(t, field)
		if protovalidate.Validate(wire) == nil {
			// Three bytes are a legal value of every bytes field this payload
			// has: it is a frame of its class, not a rule-breaking one.
			continue
		}

		relay.Send(t, wire)

		decoded, err := stream.Recv()
		require.NotErrorIs(t, err, pairing.ErrUnmappableFrame, "%s reads as outside the contract", field.Name())
		require.NotEmpty(t, decoded.Kind, "%s lost its kind", field.Name())

		if decoded.Kind == pairing.HubFrameUnknown {
			require.NoError(t, err, "%s is not answered as unsupported", field.Name())

			continue
		}

		require.ErrorIs(t, err, pairing.ErrUndecodableFrame, "%s was not refused", field.Name())
		refused[decoded.Kind] = true

		switch decoded.Kind { //nolint:exhaustive // only the session frames carry nothing inland once refused.
		case pairing.HubFrameHeartbeat, pairing.HubFrameRelayStored, pairing.HubFrameCeremonyAbort,
			pairing.HubFrameDirectoryActivity, pairing.HubFrameBackup:
			require.Equal(t, pairing.HubFrame{Kind: decoded.Kind}, decoded,
				"a refused %s carried its payload inland", field.Name())
		default:
		}
	}

	for _, kind := range []pairing.HubFrameKind{
		pairing.HubFrameHeartbeat, pairing.HubFrameRelayStored, pairing.HubFrameCeremonyAbort,
		pairing.HubFrameDirectoryActivity, pairing.HubFrameError, pairing.HubFrameEnvelope, pairing.HubFrameControl,
		pairing.HubFrameBackup,
	} {
		require.True(t, refused[kind], "no rule-breaking frame of kind %s was sent", kind)
	}
}

// A directory answer naming no lookup this stream waits for is refused as
// that one frame, with its kind: a Hub answering late or twice ends nothing.
func TestADirectoryAnswerNoLookupWaitsForIsRefusedNotFatal(t *testing.T) {
	t.Parallel()

	stream, relay := connectedStream(t)

	unknown := uuid.New()
	wire := &relayv1.HubFrame{}
	wire.SetSignerBundleResult(relayv1.SignerBundleResult_builder{
		RequestId: unknown[:],
		Error:     new(relayv1.SignerBundleError_SIGNER_BUNDLE_ERROR_NOT_FOUND),
	}.Build())
	relay.Send(t, wire)

	decoded, err := stream.Recv()
	require.ErrorIs(t, err, pairing.ErrUndecodableFrame)
	require.NotErrorIs(t, err, pairing.ErrUnmappableFrame)
	require.Equal(t, pairing.HubFrame{Kind: pairing.HubFrameDirectoryActivity}, decoded)
}

// connectedStream is this adapter connected to the contract's own server.
func connectedStream(t *testing.T) (*Stream, *relaytest.Relay) {
	t.Helper()

	relay := relaytest.Start(t)

	stream, err := NewWithTransport(5*time.Second, testBackends(), relay.Credentials()).
		Connect(t.Context(), relay.Address())
	require.NoError(t, err)

	t.Cleanup(func() { require.NoError(t, stream.Close()) })

	relay.AwaitConnection(t)

	return stream, relay
}

// laterVaultManifest is a valid version 1 of a vault: what a hub proposes
// after the first version.
func laterVaultManifest(t *testing.T, vaultID uuid.UUID) artifacts.VaultManifest {
	t.Helper()

	signers := []uuid.UUID{
		uuid.MustParse("11111111-1111-4111-8111-111111111111"),
		uuid.MustParse("22222222-2222-4222-8222-222222222222"),
		uuid.MustParse("33333333-3333-4333-8333-333333333333"),
	}

	participants := make([]artifacts.Participant, 0, len(signers))
	for index, signer := range signers {
		participants = append(participants, artifacts.Participant{
			SignerID:                 signer,
			IdentityKeyFingerprint:   testFingerprint(byte(index) + 0x10),
			EncryptionKeyFingerprint: testFingerprint(byte(index) + 0x40),
			Seat:                     artifacts.NewSeat(uuid.Must(uuid.NewV7())),
		})
	}

	created := time.Date(2026, time.December, 1, 10, 0, 0, 0, time.UTC)
	manifest := artifacts.VaultManifest{
		Version:           artifacts.VaultManifestVersion2,
		VaultID:           vaultID,
		Sequence:          1,
		PreviousVaultHash: "sha256:" + strings.Repeat("ab", 32),
		Change:            artifacts.ChangeReplacement,
		Participants:      participants,
		AccessRule: accessrule.Rule{
			Required: []accessrule.SignerID{signers[0]}, Optional: []accessrule.SignerID{signers[1], signers[2]},
			Threshold: 1,
		},
		CreatedAtUnixMs: created.UnixMilli(),
		ExpiresAtUnixMs: created.Add(time.Hour).UnixMilli(),
	}
	require.NoError(t, manifest.Validate())

	return manifest
}

func testFingerprint(seed byte) identity.Fingerprint {
	return identity.Fingerprint("sha256:" + hex.EncodeToString(bytes.Repeat([]byte{seed}, 32)))
}

// recordingVersions is the later-version path as the worker sees it, keeping
// the name of every method a frame reached.
type recordingVersions struct {
	calls []string
}

func (r *recordingVersions) Invited(context.Context, artifacts.VaultManifest) (vault.Handled, error) {
	r.calls = append(r.calls, "Invited")

	return vault.HandledAs(vault.HandlingIgnored), nil
}

func (r *recordingVersions) Lineage(context.Context, ids.VaultID, []artifacts.LineageEntry) (vault.Handled, error) {
	r.calls = append(r.calls, "Lineage")

	return vault.HandledAs(vault.HandlingIgnored), nil
}

func (r *recordingVersions) Notice(context.Context, pairing.VaultNotice) (vault.Handled, error) {
	r.calls = append(r.calls, "Notice")

	return vault.HandledAs(vault.HandlingIgnored), nil
}

func (r *recordingVersions) OwnDecisions(context.Context, ids.VaultID, []signed.Signed) (vault.Handled, error) {
	r.calls = append(r.calls, "OwnDecisions")

	return vault.HandledAs(vault.HandlingIgnored), nil
}

// A vault invitation's manifest is held to the bound every vault frame's
// manifest is, before it is hashed or decoded: one byte past it is refused
// with its class and carries nothing inland; at the bound it decodes.
func TestAVaultInvitationManifestIsBoundedBeforeAnythingReadsIt(t *testing.T) {
	t.Parallel()

	invitation := func(size int) *relayv1.HubFrame {
		wire := &relayv1.HubFrame{}
		wire.SetVaultInvitation(relayv1.VaultInvitation_builder{
			ManifestCanonical: bytes.Repeat([]byte{0x5a}, size),
		}.Build())

		return wire
	}

	frame, err := decodeHubFrame(invitation(vault.MaxManifestCanonicalBytes + 1))
	requireUndecodableControl(t, frame, err, pairing.ControlVaultInvitation)
	require.Empty(t, frame.Control.Canonical, "a refused invitation carried its manifest inland")

	frame, err = decodeHubFrame(invitation(vault.MaxManifestCanonicalBytes))
	require.NoError(t, err)
	require.Len(t, frame.Control.Canonical, vault.MaxManifestCanonicalBytes)
}
