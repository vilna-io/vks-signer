package audit

import (
	"bytes"
	"slices"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// EventType is this signer's lowercase audit vocabulary. Canonical audit
// artifacts carry these values as strings; the signer owns the allowed set.
//
// The members read as lifecycles. The vault events open with vault_invited
// (the Hub's manifest arrived), are decided by the manager's acceptance or
// rejection, and end in vault_expired when the window closed on an undecided
// one. A later version of a vault has its own events: the managers' acceptance,
// rejection or revocation of it (vault_version_accepted, vault_version_rejected,
// vault_version_revoked), its finality (vault_version_final), its withdrawal
// once this node had decided it (vault_version_withdrawn), two versions of one
// depth that both claim finality (vault_conflict_recorded), the managers'
// confirmation of a version that removes this node (vault_removal_recorded),
// and the node giving up its seat when such a version became final
// (vault_replaced). No event records the mere receipt of a later version. The
// account events open with account_created (an accepted vault's
// manifest was admitted as an account), record every projection move as
// account_state_changed, and refuse before any ceremony starts with
// account_refused_max_accounts (the ceiling) or account_refused_in_progress
// (the vault's previous account had not finished its key generation). The
// ceremony, material, certificate and transaction events follow the same
// shape over one account epoch. A finished key generation is recorded as
// key_attestation_emitted; dkg_attestation_emitted names the same step on rows
// whose stored answer is a DKG attestation, and this build does not write
// it. The security findings are mismatch_detected and replay_detected,
// startup_integrity_failure is the startup one, and
// transaction_received records admission, with the related transaction events
// preserving refusals, decisions and results across redelivery. The backup
// events are recovery_key_issued (the node issued a recovery key for a vault),
// recovery_key_conflict_recorded (a participant signed two different keys under
// one issue), backup_share_mismatch_recorded (a verified copy of a seat carries
// another own public share than the one pinned for it) and
// backup_round_confirmed (the node confirmed a backup round of an account
// under a target it had not recorded for it). No event records the start of a
// round, a copy or an attestation. The transfer events are restore_part_issued
// (the node stored a restore part it made from its copy of a seat for the
// seat's new holder) and share_restored (the node stored a seat's share it
// restored as the seat's new holder); each is written once per account,
// target version, seat and copy, however often the hub opens a try of the
// same facts, at whatever key epoch. transfer_key_attested records a key
// attestation the node signed for a try, once per account, target version,
// seat, origin, own public share and base certificate.
// transfer_certificate_accepted records the node's acceptance of a draft of
// a certificate that moves an account to a later key epoch, once per
// account, key epoch and certificate, and account_switched the node's switch
// of an account to such a certificate, once per account, key epoch and
// certificate. A try refused at the account limit is
// recorded with account_refused_max_accounts once per account and target
// version; no event records a restore refusal, an admitted try, a self-test
// or an abort.
//
// ENUM(SignerInitialized=signer_initialized, HubPaired=hub_paired, HubUnpaired=hub_unpaired,
// RPCSourceReplaced=rpc_source_replaced, RPCSourceDeleted=rpc_source_deleted,
// VaultInvited=vault_invited, VaultAccepted=vault_accepted, VaultRejected=vault_rejected,
// VaultExpired=vault_expired, VaultVersionAccepted=vault_version_accepted,
// VaultVersionRejected=vault_version_rejected, VaultVersionRevoked=vault_version_revoked,
// VaultVersionFinal=vault_version_final, VaultVersionWithdrawn=vault_version_withdrawn,
// VaultConflictRecorded=vault_conflict_recorded, VaultRemovalRecorded=vault_removal_recorded,
// VaultReplaced=vault_replaced, AccountCreated=account_created,
// AccountStateChanged=account_state_changed,
// AccountRefusedMaxAccounts=account_refused_max_accounts,
// AccountRefusedInProgress=account_refused_in_progress, AccountClosed=account_closed,
// AccountCloseRefused=account_close_refused, CeremonyStarted=ceremony_started,
// CeremonySucceeded=ceremony_succeeded, CeremonyFailed=ceremony_failed,
// CeremonyAborted=ceremony_aborted, MismatchDetected=mismatch_detected,
// ReplayDetected=replay_detected, MaterialPersisted=material_persisted,
// MaterialQuarantined=material_quarantined, MaterialActivated=material_activated,
// DKGAttestationEmitted=dkg_attestation_emitted, KeyAttestationEmitted=key_attestation_emitted,
// ActivationSigned=activation_signed,
// CertificateAccepted=certificate_accepted, StartupIntegrityFailure=startup_integrity_failure,
// TransactionReceived=transaction_received, TransactionRefused=transaction_refused,
// TransactionDecided=transaction_decided, TransactionSigned=transaction_signed,
// RecoveryKeyIssued=recovery_key_issued,
// RecoveryKeyConflictRecorded=recovery_key_conflict_recorded,
// BackupShareMismatchRecorded=backup_share_mismatch_recorded,
// BackupRoundConfirmed=backup_round_confirmed,
// RestorePartIssued=restore_part_issued, ShareRestored=share_restored,
// TransferKeyAttested=transfer_key_attested,
// TransferCertificateAccepted=transfer_certificate_accepted, AccountSwitched=account_switched)
//
//go:generate go tool go-enum --values
type EventType string

// RecordedOnceTypes are the event types the chain records once per fact,
// however often the frame that carries the fact is redelivered: an event of
// one of them is found by its type and payload hash. The storage indexes
// exactly these types, so a type joins this set together with the index and
// the statement that find it.
func RecordedOnceTypes() []EventType {
	return []EventType{EventTypeRestorePartIssued, EventTypeShareRestored,
		EventTypeAccountRefusedMaxAccounts, EventTypeTransferKeyAttested, EventTypeTransferCertificateAccepted,
		EventTypeAccountSwitched}
}

// RecordedOnce reports whether the chain records events of this type once
// per fact.
func (t EventType) RecordedOnce() bool {
	return slices.Contains(RecordedOnceTypes(), t)
}

// Subject names what one event is about: the vault and the account a decision
// or ceremony touched. Both identifiers are optional — an event about neither
// (a signer initialising itself, a Hub pairing) carries the zero Subject —
// and what a caller passes here lands in the signed artifact's canonical
// bytes and the storage row alike, so an event on the chain names its own
// subject itself rather than leaving it to the reader to infer.
type Subject struct {
	VaultID   null.Null[ids.VaultID]
	AccountID null.Null[ids.AccountID]
}

// The constructors spell the four shapes a Subject legitimately takes. The
// explicit nil is the honest value, not a placeholder: a vault decision has
// no account to name, and naming one that does not exist would put a claim
// in the signed chain no row could back.

// NoSubject names an event about neither a vault nor an account — the signer
// itself.
func NoSubject() Subject {
	var none Subject

	return none
}

// VaultSubject names the vault lifecycle's own events: an invitation, a
// manager's decision. They happen before any account exists inside the vault.
func VaultSubject(vaultID ids.VaultID) Subject {
	return Subject{VaultID: null.From(vaultID), AccountID: null.Null[ids.AccountID]{}}
}

// AccountSubject names a ceremony or a transaction. The account is the join
// to its vault, so the account id alone identifies the subject without a
// second read the path has no other reason to make.
func AccountSubject(accountID ids.AccountID) Subject {
	return Subject{VaultID: null.Null[ids.VaultID]{}, AccountID: null.From(accountID)}
}

// AccountInVault names an event whose path holds both identifiers already,
// because both halves belong in the chain — a certificate activating an
// account inside its vault.
func AccountInVault(vaultID ids.VaultID, accountID ids.AccountID) Subject {
	return Subject{VaultID: null.From(vaultID), AccountID: null.From(accountID)}
}

// ActorKind describes unsigned local attribution; it is never part of the signed artifact.
//
// ENUM(Human=human, System=system, HistoricalUnknown=historical_unknown)
//
//go:generate go tool go-enum --values
type ActorKind string

type Actor struct {
	UserID        ids.UserID
	LoginSnapshot string
}

// Event is one link of this signer's append-only audit chain: the signed
// artifact's fields beside the storage row's own bookkeeping. VaultID and
// AccountID name what the event is about and are null when it is about
// neither -- a signer initialising itself is about no vault, a vault
// decision is about a vault and no account, a ceremony is about both.
//
// ActorKind says who the unsigned attribution names: a human carries the
// Actor beside it, the system and an event written before attribution existed
// carry none. NewEvent is the one place that pairs them.
type Event struct {
	ActorKind         ActorKind
	Actor             *Actor
	EventID           ids.EventID
	SignerID          ids.SignerID
	VaultID           null.Null[ids.VaultID]
	AccountID         null.Null[ids.AccountID]
	Sequence          int64
	PreviousEventHash null.Null[string]
	EventType         EventType
	// EventPayloadHash is deliberately empty when an event has no payload.
	EventPayloadHash  string
	CanonicalBytes    []byte
	CanonicalHash     string
	IdentitySignature []byte
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// EventParams is what one link of the chain is built from: its identity, what
// it is about, the vocabulary word and payload digest it records, and the human
// it is attributed to (none for the system).
type EventParams struct {
	EventID     ids.EventID
	SignerID    ids.SignerID
	Subject     Subject
	EventType   EventType
	PayloadHash string
	Actor       *Actor
}

// NewEvent builds the next link over head, which is nil exactly once per
// signer: the first event opens the chain at sequence zero with no
// predecessor, and that emptiness is what makes the head identifiable. The
// sequence, the predecessor hash, the signed artifact and its canonical bytes
// and hash are derived here and nowhere else, so a chain field cannot be set
// by hand. The signature is the identity custodian's and is added after.
func NewEvent(head *Event, params EventParams, occurredAt time.Time) (*Event, error) {
	if !params.EventType.IsValid() {
		return nil, werr.Wrapf(ErrInvalidEvent, "event type %q is not in this signer's vocabulary", params.EventType)
	}

	var (
		sequence int64
		previous null.Null[string]
	)

	if head != nil {
		sequence = head.Sequence + 1
		hash := head.CanonicalHash
		previous = null.From(hash)
	}

	//nolint:exhaustruct_v5 // VaultID and AccountID stay zero unless the subject names one, below.
	signed := artifacts.AuditEvent{
		Version:           artifacts.AuditEventVersion,
		EventID:           params.EventID.UUID(),
		SignerID:          params.SignerID.UUID(),
		Sequence:          uint64(sequence),
		PreviousEventHash: previous.Or(""),
		EventType:         artifacts.EventType(params.EventType),
		EventPayloadHash:  params.PayloadHash,
		CreatedAtUnixMs:   occurredAt.UnixMilli(),
		IdentitySignature: nil,
	}

	if params.Subject.VaultID.Valid {
		signed.VaultID = params.Subject.VaultID.Val.UUID()
	}

	if params.Subject.AccountID.Valid {
		signed.AccountID = params.Subject.AccountID.Val.UUID()
	}

	kind := ActorKindSystem
	if params.Actor != nil {
		kind = ActorKindHuman
	}

	return &Event{
		ActorKind:         kind,
		Actor:             params.Actor,
		EventID:           params.EventID,
		SignerID:          params.SignerID,
		VaultID:           params.Subject.VaultID,
		AccountID:         params.Subject.AccountID,
		Sequence:          sequence,
		PreviousEventHash: previous,
		EventType:         params.EventType,
		EventPayloadHash:  params.PayloadHash,
		CanonicalBytes:    signed.Canonical(),
		CanonicalHash:     signed.Hash(),
		IdentitySignature: nil,
		CreatedAt:         occurredAt,
		UpdatedAt:         occurredAt,
	}, nil
}

func (e *Event) Clone() *Event {
	if e == nil {
		return nil
	}
	result := *e
	if e.Actor != nil {
		actor := *e.Actor
		result.Actor = &actor
	}
	result.CanonicalBytes = bytes.Clone(e.CanonicalBytes)
	result.IdentitySignature = bytes.Clone(e.IdentitySignature)
	if e.PreviousEventHash.Valid {
		previous := e.PreviousEventHash.Val
		result.PreviousEventHash = null.From(previous)
	}
	if e.VaultID.Valid {
		vaultID := e.VaultID.Val
		result.VaultID = null.From(vaultID)
	}
	if e.AccountID.Valid {
		accountID := e.AccountID.Val
		result.AccountID = null.From(accountID)
	}

	return &result
}
