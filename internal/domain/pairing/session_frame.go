package pairing

import (
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// HubFrame is one Hub-to-signer stream operation. Exactly one payload pointer
// is set, and Kind names which: a tagged union rather than an interface,
// because every consumer here switches on the tag and none of them dispatches
// through behaviour the payloads would have to share.
type HubFrame struct {
	Kind           HubFrameKind
	Hello          *HubHello
	UpdateRequired *UpdateRequired
	Heartbeat      *Heartbeat
	Control        *Control
	Envelope       *Envelope
	RelayStored    *RelayReceipt
	Error          *ProtocolError
	CeremonyAbort  *CeremonyAbort
	Backup         *BackupFrame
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

// ControlResponse is one committed signer answer, sent back as the exact
// stored bytes. QuorumSignature is set only by the designated result party of
// an activation self-test; its absence everywhere else is expected.
type ControlResponse struct {
	Class           ResponseClass
	Artifact        SignedArtifact
	QuorumSignature []byte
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
	LineageRequest   *VaultLineageRequest
	ConflictReport   *VaultConflictReport
	// Artifact is the signed artifact of a recovery key announcement, a
	// share backup, a backup attestation, a restore part or a restore
	// attestation, sent as the node stored it.
	Artifact *SignedArtifact
	// Attached is the share backup copy a restore part was made from, sent
	// beside the part when the request asked for it.
	Attached *SignedArtifact
	// Inventory is the list of the copies the node holds of one account,
	// answering the hub's inventory request.
	Inventory *InventoryList
	// Follow is a second frame the session sends after this one, on the
	// same session and stamped the same way; nil for none. It is never nested: a follower
	// with a follower of its own is a defect of the node, and the session
	// does not send the inner one. Only the session's settling of a control
	// reaction sends a follower, and it splits it off before either frame
	// is encoded, so the encoder refuses a frame that still carries one.
	Follow *SignerFrame
}

// VaultLineageRequest asks the Hub for the complete lineage of one vault.
type VaultLineageRequest struct {
	VaultID ids.VaultID
}

// VaultConflictReport is this signer's report of two versions of one vault at
// the same depth: its own final version there, and a version withdrawn for it,
// each with all its signed decisions. The report is unsigned; the decisions
// inside are the proof.
type VaultConflictReport struct {
	Own, Conflicting VaultVersionFrame
}

// SignerDirectoryRequest carries only correlation and crypto signer identities.
type SignerDirectoryRequest struct {
	RequestID ids.DirectoryRequestID
	SignerIDs []ids.SignerID
}
