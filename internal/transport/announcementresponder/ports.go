package announcementresponder

import (
	"context"
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsettings "github.com/vilna-io/vks-signer/internal/domain/settings"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// Every port below is declared by its consumer and satisfied by an adapter
// that never imports this package: the storage repository, the identity
// custodian, the gRPC dialer, and the worker layer. Their signatures are
// product-owned domain types throughout, which is what lets the composition
// root be the only place the two sides meet.

// PairingRepository is the singleton Hub binding, read while unpaired and
// fenced before every connection.
//
// AdvanceSessionGeneration is transaction-scoped: it must be called inside a
// TransactionManager.Do, which is why both ports are injected rather than one.
type PairingRepository interface {
	Get(ctx context.Context) (*pairing.HubPairing, bool, error)
	AdvanceSessionGeneration(ctx context.Context, updatedAt time.Time) (*pairing.HubPairing, error)
}

// SettingsRepository reads the manager-owned name and records the Hub's answer.
// The API and worker communicate name changes through the shared database;
// the session rereads settings on its heartbeat tick.
//
// Get reports found == false before naming. SetHubName updates only worker-owned
// columns; separate database grants prevent it from overwriting the API's name.
type SettingsRepository interface {
	Get(ctx context.Context) (*domainsettings.Settings, bool, error)
	SetHubName(ctx context.Context, name string, status domainsettings.HubNameStatus, now time.Time) error
}

// SupportRepository records what the paired Hub said about this build, for the
// API process to read: the announcement with the Hub's verified answer to it,
// and the latest verified support policy.
//
// RecordAnswer replaces the previous answer whole and keeps the stored policy.
// It stores every answer this signer accepted, normalising what the table
// cannot hold (a negative deadline as none, U+0000 in reason or detail as
// U+FFFD); ObservedAt is kept to the millisecond. When it fails, the previous
// answer stays in place and is what the API shows until a later handshake
// records again.
//
// RecordPolicy writes only when no policy is stored or the new one was issued
// strictly later, and reports which happened: PolicyRecordStored,
// PolicyRecordNotNewer (the stored policy is as new or newer), or
// PolicyRecordUnanswered (no answer from that Hub is recorded yet, nothing
// written).
type SupportRepository interface {
	RecordAnswer(
		ctx context.Context,
		hubID ids.HubID,
		announcement pairing.Announcement,
		answer pairing.SupportAnswer,
	) error
	RecordPolicy(ctx context.Context, hubID ids.HubID, policy pairing.SupportPolicy) (pairing.PolicyRecord, error)
}

// TransactionManager owns the transaction boundary the fence increment needs.
type TransactionManager interface {
	Do(ctx context.Context, fn func(context.Context) error) error
}

// SessionIdentity is the narrowest identity capability a Hub session needs:
// this signer's public metadata, and a signature over the canonical hello body
// and nothing else. It cannot seal, open or sign any other domain.
type SessionIdentity interface {
	Metadata(ctx context.Context) (domainsigner.Identity, error)
	SignSessionHello(ctx context.Context, value domainsigner.SessionHelloCanonical) ([]byte, error)
}

// ControlReactions is the control plane's seam. One admitted announcement, one
// call; the implementation owns its own transaction boundary and side effects
// and returns when its unit of work is committed. It is called from the two
// control strands, so it must be safe for two concurrent calls.
//
// What comes back is the frame to send, which is how a worker that owns no
// transport reaches the wire at all. A nil frame means the announcement was
// understood and nothing is committed to say about it yet — which is exactly
// what an unanswered control already means to the Hub, so the control simply
// stays due there. An error means the same to the Hub and something else to
// the log: the reaction did not finish.
//
// deadline reports the deadline the lane CURRENTLY holds for this control, not
// the one the frame carried when the strand picked it up: the Hub restamps
// timing on every reconciliation pass and extends a deadline as an attempt
// makes progress, and a coalesced re-announcement updates the held value while
// this call is still running.
//
// The session stamps this signer's identity and the session generation onto a
// returned protocol error before sending it. Those are facts about the
// connection rather than about the announcement, and a worker that had to know
// them would need a transport it deliberately does not have.
//
// Implemented in internal/workers/announcementresponder.
type ControlReactions interface {
	Announce(
		ctx context.Context,
		control pairing.Control,
		deadline pairing.Deadline,
	) (*pairing.SignerFrame, error)
}

// MPCReactions is the relay plane's seam.
//
// Deliver validates one envelope against the live attempt it names and admits
// it; what comes back is the frame that outcome earns — the recipient
// acknowledgement, or the attempt-scoped protocol error the V1 table fixes.
// A nil frame is the deliberate silence of a saturated queue or an attempt
// that closed underneath the delivery: nothing is acknowledged and the Hub
// redelivers while the attempt is inside its deadline.
//
// Stored is the sender-side receipt telling this signer the Hub durably holds
// an envelope it sent, which is what lets the in-memory copy go.
//
// Terminate applies an attempt-terminal condition the HUB reported. It shares
// the strand with the other two so it cannot overtake an envelope of the very
// attempt it ends, and a report that names no attempt is informational only.
//
// Attach publishes ONE session to the relay plane, offers the first bounded
// retransmission pass and returns the attachment: the retry strand drives every
// later pass through it, and the session's withdrawal is its Withdraw. Attach
// starts no goroutine. The plane outlives any single session on purpose: an ordinary disconnect
// does not destroy a running native computation, so the attempts that survive
// it resend through whichever session is attached next.
//
// ExtendLease renews an attempt while its control strand is occupied. Renewals
// travel through the relay queue because their database work must not block the
// reader. A saturated queue drops the renewal; a later reannouncement retries it.
//
// It is a no-op for an attempt this process holds no row for, or is not
// currently running, and a failure is logged and left for the next
// re-announcement to retry, exactly as a failed Deliver is.
//
// Abort applies the Hub's own statement that one ceremony attempt is over.
// It travels this lane rather than the control one for the same reason
// ExtendLease does: an abort must reach a run that can be holding the
// control strand for the whole of a multi-round ceremony, and this is the
// lane already built to carry an attempt-scoped instruction past that
// (Terminate's own path). What comes back is only an error to log: the frame
// carries no reason and earns no answer of its own — the Hub already knows
// the attempt is over, and a reply would be this signer answering a
// statement, not a question.
//
// Deliver, Stored, ExtendLease and Abort are called from the single MPC
// strand, so none is called concurrently with itself or with the others.
// Attach is called by that same strand, once, before it takes anything.
//
// Implemented in internal/workers/announcementresponder.
type MPCReactions interface {
	Deliver(ctx context.Context, envelope pairing.Envelope) (*pairing.SignerFrame, error)
	Stored(ctx context.Context, receipt pairing.RelayReceipt) error
	Attach(link workersannouncementresponder.Link) workersannouncementresponder.Attachment
	Terminate(ctx context.Context, reported pairing.ProtocolError) error
	ExtendLease(ctx context.Context, attemptID ids.AttemptID, announcedUnixMs int64) error
	Abort(ctx context.Context, abort pairing.CeremonyAbort) error
}

// VaultSessions is the vault plane's seam: how the node asks the Hub for a
// vault's lineage and reports a conflict, through whichever session is
// attached.
//
// Attach publishes ONE session for as long as it runs and returns at once
// with the attachment whose Withdraw ends that publication; Withdraw returns
// only once nothing of the attachment is still running. What the node must
// tell the Hub on every connect is sent by a pass of its own through the
// link's Await, which waits for the writer and ends with ctx -- the session's
// own. The link's Send never waits: the plane is driven from worker
// goroutines that must not stall on a Hub that has stopped reading.
//
// Implemented in internal/workers/announcementresponder.
type VaultSessions interface {
	Attach(ctx context.Context, link workersannouncementresponder.Link) workersannouncementresponder.VaultAttachment
}

// BackupSessions is the backup plane's seam. Attach starts the backup
// session of one Hub session: what the session's backup strand hands each
// backup frame to, and the key passes it runs. The backup session belongs to
// that strand alone and is called one call at a time; it is dropped when the
// session ends.
//
// Implemented in internal/workers/announcementresponder.
type BackupSessions interface {
	Attach(link workersannouncementresponder.Link) workersannouncementresponder.BackupSession
}

// SessionDrain is the bounded shutdown work that belongs to the worker layer:
// a live native MPC computation is aborted, its attempt is moved to a terminal
// state with bounded database work, and any uncommitted material is
// quarantined.
//
// It is a port rather than inline code because the ORDER is this package's to
// fix and the WORK is the worker layer's to do. Both halves are implemented in
// internal/workers/announcementresponder and composed at the entrypoint.
type SessionDrain interface {
	AbortNativeAttempts(ctx context.Context) error
	QuarantinePendingMaterial(ctx context.Context) error
}

// Stream is one open Hub session as everything above the gRPC adapter sees
// it: frames in, frames out, directory lookup on the same stream, and a
// close that is safe to call more than once.
//
// Send and Recv may each be called from one goroutine at a time -- the session
// runs exactly one reader and one serialized writer, which is what the
// underlying bidirectional stream allows -- and Close may be called from any
// goroutine at any time, including while a Recv is blocked, because closing is
// how a blocked Recv is unblocked.
//
// ResolveSigners is the untrusted discovery half of the channel: correlated
// requests on this authenticated stream, answered with public keys and nothing
// else, and cancelled when the caller or this session ends. Every bundle it
// returns is checked against the accepted vault manifest's own fingerprints by
// pairing.VerifyRoster before a single byte is sealed to it.
//
// Implemented in internal/infrastructure/hubclient.
type Stream interface {
	Send(frame pairing.SignerFrame) error
	Recv() (pairing.HubFrame, error)
	Close() error
	ResolveSigners(ctx context.Context, signerIDs []ids.SignerID) ([]pairing.SignerBundle, error)
}

// Dialer opens a stream to the pinned relay endpoint. The endpoint is the raw
// relay address persisted at pairing time; no scheme, no path.
//
// Implemented in internal/infrastructure/hubclient.
type Dialer interface {
	Connect(ctx context.Context, endpoint string) (Stream, error)
}

// PolicySource asks the paired Hub for its signed support policy: one unary
// call to the same relay endpoint, outside the session stream. What comes back
// is the policy's bytes and the signature over them, as the Hub sent them and
// unverified; the caller decodes and verifies them against the pinned key.
// The call is bounded by ctx alone.
//
// Implemented in internal/infrastructure/hubsupport.
type PolicySource interface {
	FetchPolicy(ctx context.Context, endpoint string) (pairing.SignedArtifact, error)
}

// DirectoryRequestSource exposes requests to the session's existing single writer.
// Replies are consumed by the adapter's same reader before business dispatch.
type DirectoryRequestSource interface {
	DirectoryRequests() <-chan pairing.SignerFrame
}
