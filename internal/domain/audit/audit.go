package audit

import (
	"bytes"
	"time"

	"github.com/gokern/null"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// EventType is this signer's lowercase audit vocabulary. Canonical audit
// artifacts carry these values as strings; the signer owns the allowed set.
type EventType string

const (
	EventSignerInitialized EventType = "signer_initialized"
	EventHubPaired         EventType = "hub_paired"
	EventHubUnpaired       EventType = "hub_unpaired"
	EventRPCSourceReplaced EventType = "rpc_source_replaced"
	EventRPCSourceDeleted  EventType = "rpc_source_deleted"

	// EventVaultInvited opens the vault lifecycle: invited when the Hub's
	// manifest arrived, decided by the manager's acceptance or rejection,
	// expired when the window closed on an undecided one.
	EventVaultInvited  EventType = "vault_invited"
	EventVaultAccepted EventType = "vault_accepted"
	EventVaultRejected EventType = "vault_rejected"
	EventVaultExpired  EventType = "vault_expired"

	// EventAccountCreated opens the account lifecycle: created when an
	// accepted vault's manifest was admitted as an account, state_changed on
	// every projection move, refused_max_accounts when the ceiling refused a
	// new one before any ceremony started, refused_in_progress when the
	// vault's previous account had not finished its key generation.
	EventAccountCreated            EventType = "account_created"
	EventAccountStateChanged       EventType = "account_state_changed"
	EventAccountRefusedMaxAccounts EventType = "account_refused_max_accounts"
	EventAccountRefusedInProgress  EventType = "account_refused_in_progress"
	EventAccountClosed             EventType = "account_closed"
	EventAccountCloseRefused       EventType = "account_close_refused"

	// EventCeremonyStarted opens the ceremony lifecycle over one account
	// epoch.
	EventCeremonyStarted   EventType = "ceremony_started"
	EventCeremonySucceeded EventType = "ceremony_succeeded"
	EventCeremonyFailed    EventType = "ceremony_failed"
	EventCeremonyAborted   EventType = "ceremony_aborted"

	// EventMismatchDetected opens the security findings.
	EventMismatchDetected EventType = "mismatch_detected"
	EventReplayDetected   EventType = "replay_detected"

	// EventMaterialPersisted opens the material lifecycle over one account
	// epoch.
	EventMaterialPersisted   EventType = "material_persisted"
	EventMaterialQuarantined EventType = "material_quarantined"
	EventMaterialActivated   EventType = "material_activated"

	// EventDKGAttestationEmitted opens the certificate rounds.
	EventDKGAttestationEmitted EventType = "dkg_attestation_emitted"
	EventActivationSigned      EventType = "activation_signed"
	EventCertificateAccepted   EventType = "certificate_accepted"

	// EventStartupIntegrityFailure opens the startup integrity findings.
	EventStartupIntegrityFailure EventType = "startup_integrity_failure"

	// EventTransactionReceived records admission. Related transaction events
	// preserve refusals, decisions, and results across redelivery.
	EventTransactionReceived EventType = "transaction_received"
	EventTransactionRefused  EventType = "transaction_refused"
	EventTransactionDecided  EventType = "transaction_decided"
	EventTransactionSigned   EventType = "transaction_signed"
)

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

// EventTypes lists every EventType, in declaration order. It exists so a
// completeness test can enumerate the set instead of restating it.
func EventTypes() []EventType {
	return []EventType{
		EventSignerInitialized,
		EventHubPaired,
		EventHubUnpaired,
		EventRPCSourceReplaced,
		EventRPCSourceDeleted,
		EventVaultInvited,
		EventVaultAccepted,
		EventVaultRejected,
		EventVaultExpired,
		EventAccountCreated,
		EventAccountStateChanged,
		EventAccountRefusedMaxAccounts,
		EventAccountRefusedInProgress,
		EventAccountClosed,
		EventAccountCloseRefused,
		EventCeremonyStarted,
		EventCeremonySucceeded,
		EventCeremonyFailed,
		EventCeremonyAborted,
		EventMismatchDetected,
		EventReplayDetected,
		EventMaterialPersisted,
		EventMaterialQuarantined,
		EventMaterialActivated,
		EventDKGAttestationEmitted,
		EventActivationSigned,
		EventCertificateAccepted,
		EventStartupIntegrityFailure,
		EventTransactionReceived,
		EventTransactionRefused,
		EventTransactionDecided,
		EventTransactionSigned,
	}
}

// ActorKind describes unsigned local attribution; it is never part of the signed artifact.
type ActorKind string

const (
	ActorHuman             ActorKind = "human"
	ActorSystem            ActorKind = "system"
	ActorHistoricalUnknown ActorKind = "historical_unknown"
)

type Actor struct {
	UserID        ids.UserID
	LoginSnapshot string
}

// Event is one link of this signer's append-only audit chain: the signed
// artifact's fields beside the storage row's own bookkeeping. VaultID and
// AccountID name what the event is about and are nil when it is about
// neither -- a signer initialising itself is about no vault, a vault
// decision is about a vault and no account, a ceremony is about both.
type Event struct {
	ActorKind         ActorKind
	Actor             *Actor
	EventID           ids.EventID
	SignerID          ids.SignerID
	VaultID           null.Null[ids.VaultID]
	AccountID         null.Null[ids.AccountID]
	Sequence          int64
	PreviousEventHash null.Null[string]
	EventType         string
	// EventPayloadHash is deliberately empty when an event has no payload.
	EventPayloadHash  string
	CanonicalBytes    []byte
	CanonicalHash     string
	IdentitySignature []byte
	CreatedAt         time.Time
	UpdatedAt         time.Time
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
