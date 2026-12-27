package pairing

import (
	"fmt"
	"strings"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// BackupClass names one frame the session's backup strand handles: a backup
// frame a hub sends about a round of an account -- the start of the round
// with the recovery keys and the account certificate, the holders' copies of
// their shares, and the round's result -- the hub's abort of an attempt,
// offered to the strand as the abort of a transfer try it may name, or a
// frame of a restore of one seat: the request for the node's part as an
// issuer, and the bundle the seat's new holder restores the share from -- or
// the hub's request for the list of the copies the node holds of one account
// of one vault.
//
// ENUM(round_start, share_backups, round_result, try_abort, restore_request, restore_bundle, inventory_request)
//
//go:generate go tool go-enum --values
type BackupClass string

// CertificateFrame is an account certificate as a backup frame carries it:
// its canonical bytes and its participants' signed acceptances beside them.
type CertificateFrame struct {
	Canonical   []byte
	Acceptances []SignedArtifact
}

// RestoreRequest is the hub's request that the node, as an issuer, send its
// part of a restore of one seat of an account to the seat's new holder: the
// account and attempt it names, the account manifest of the transfer, the
// seat, the hash of the copy to decrypt, the request's deadline, whether the
// copy is to ride along with the part, and the account certificate a node
// that holds no state of the account starts from. Nothing here chooses the
// copy, the recipient or the version a part is made under: the node judges
// every value against what it stored itself.
type RestoreRequest struct {
	AccountID      ids.AccountID
	AttemptID      ids.AttemptID
	Manifest       []byte
	Seat           string
	BackupHash     string
	DeadlineUnixMs int64
	IncludeBackup  bool
	Certificate    *CertificateFrame
	// SpentEpochProofs are the signed certificate acceptances of the account
	// the Hub lists as proof that key epochs were spent, exactly as they
	// travelled; none is evidence until the transfers verified it.
	SpentEpochProofs []SignedArtifact
}

// RestoreBundle is what the hub hands a seat's new holder to restore the
// seat's share from: the account and attempt it names, the account manifest
// of the transfer, the account certificate the transfer starts from, a
// backup copy of the seat, the issuers' parts sealed to the node, the
// recovery key announcements of the copy's round, and the bundle's
// deadline. Nothing here is trusted: the node matches the bundle to a try
// it admitted, verifies every piece against its own facts, and names in its
// answer only values of the try, of its own identity and of the copy it
// verified.
type RestoreBundle struct {
	AccountID      ids.AccountID
	AttemptID      ids.AttemptID
	Manifest       []byte
	Certificate    CertificateFrame
	Backup         SignedArtifact
	Parts          []SignedArtifact
	RecoveryKeys   []SignedArtifact
	DeadlineUnixMs int64
}

// SignedBackupAttestation is one holder's signed backup attestation as a
// round's result carries it, with the identity public key the hub says
// signed it. The key is checked against the fingerprint the node's own vault
// version records before the signature counts.
type SignedBackupAttestation struct {
	Canonical         []byte
	IdentitySignature []byte
	IdentityPublicKey []byte
}

// BackupFrame is one backup frame as the session hands it on. AccountID,
// RoundID and VaultHash only find the round; nothing here overrides what the
// node stored or verified. Which lists are set depends on Class:
//
//   - round_start: RecoveryKeys and Certificate;
//   - share_backups: Backups;
//   - round_result: VaultID, KeySetHash and Attestations;
//   - try_abort: Abort, the hub's abort of the attempt, which names no
//     round and no vault version;
//   - restore_request: Request;
//   - restore_bundle: Bundle;
//   - inventory_request: VaultID and AccountID, the vault and account whose
//     copies the hub asks the node to list.
//
// A restore frame, a try abort and an inventory request name no round and no
// vault version.
type BackupFrame struct {
	Class      BackupClass
	AccountID  ids.AccountID
	RoundID    ids.RoundID
	VaultHash  string
	VaultID    ids.VaultID
	KeySetHash string

	RecoveryKeys []SignedArtifact
	Certificate  *CertificateFrame
	Backups      []SignedArtifact
	Attestations []SignedBackupAttestation
	Abort        *CeremonyAbort
	Request      *RestoreRequest
	Bundle       *RestoreBundle
}

// BackupKey identifies the work one backup frame asks for: its class,
// account and round; for a try abort and a restore bundle its account and
// attempt; for a restore request its account, attempt and seat; for an
// inventory request its vault and account. A queue holding a frame replaces
// it with a later one under the same key.
type BackupKey string

// Key returns the frame's class and the ids that name its work, separated
// by colons: the account and round of a round frame, the account and attempt
// of a try abort and of a restore bundle, and the account, attempt and seat
// of a restore request, since each seat of one try is a request of its own,
// and the vault and account of an inventory request.
// A class this build does not declare is keyed under InvalidBackupKeyClass,
// so it shares no key with a declared class.
func (f BackupFrame) Key() BackupKey {
	switch f.Class {
	case BackupClassRoundStart, BackupClassShareBackups, BackupClassRoundResult:
		return f.keyOf(f.RoundID.String())
	case BackupClassTryAbort:
		var attemptID ids.AttemptID
		if f.Abort != nil {
			attemptID = f.Abort.AttemptID
		}

		return f.keyOf(attemptID.String())
	case BackupClassRestoreRequest:
		var (
			attemptID ids.AttemptID
			seat      string
		)

		if f.Request != nil {
			attemptID, seat = f.Request.AttemptID, f.Request.Seat
		}

		return f.keyOf(attemptID.String(), seat)
	case BackupClassRestoreBundle:
		var attemptID ids.AttemptID
		if f.Bundle != nil {
			attemptID = f.Bundle.AttemptID
		}

		return f.keyOf(attemptID.String())
	case BackupClassInventoryRequest:
		return BackupKey(strings.Join([]string{string(f.Class), f.VaultID.String(), f.AccountID.String()}, ":"))
	default:
		return BackupKey(InvalidBackupKeyClass + ":" + f.AccountID.String() + ":" + f.RoundID.String())
	}
}

// InvalidBackupKeyClass names, in its key and as its turn, a frame whose
// class this build does not declare.
const InvalidBackupKeyClass = "invalid"

// accountTurnPrefix starts the turn of a frame that takes its turn by its
// account, so it never shares one with a round frame's vault version.
const accountTurnPrefix = "account:"

// vaultTurnPrefix starts the turn of a frame that takes its turn by its
// vault, so it never shares one with a round frame's vault version or with
// an account's turn.
const vaultTurnPrefix = "vault:"

// Turn names the set of frames a queue serves in turn with the others: a
// round frame's vault version; the account of a try abort and of a restore
// frame, since they name no version; the vault of an inventory request, so
// the requests for the accounts of one vault wait behind each other and not
// in front of another vault's work; and InvalidBackupKeyClass for a class
// this build does not declare.
func (f BackupFrame) Turn() string {
	switch f.Class {
	case BackupClassRoundStart, BackupClassShareBackups, BackupClassRoundResult:
		return f.VaultHash
	case BackupClassTryAbort, BackupClassRestoreRequest, BackupClassRestoreBundle:
		return accountTurnPrefix + f.AccountID.String()
	case BackupClassInventoryRequest:
		return vaultTurnPrefix + f.VaultID.String()
	default:
		return InvalidBackupKeyClass
	}
}

// String renders the frame for a log line: its class, its ids and how many of
// each thing it carries -- a restore frame's own certificate, recovery keys,
// copy and parts -- never a byte, a hash or a seat the hub sent.
func (f BackupFrame) String() string {
	var (
		attemptID   ids.AttemptID
		certificate = f.Certificate
		keys        = len(f.RecoveryKeys)
		backups     = len(f.Backups)
		parts       int
	)

	switch {
	case f.Request != nil:
		attemptID, certificate = f.Request.AttemptID, f.Request.Certificate
	case f.Bundle != nil:
		attemptID, certificate = f.Bundle.AttemptID, &f.Bundle.Certificate
		keys, backups, parts = len(f.Bundle.RecoveryKeys), 1, len(f.Bundle.Parts)
	case f.Abort != nil:
		attemptID = f.Abort.AttemptID
	default:
		// A round frame names no attempt.
	}

	carried, acceptances := "no", 0
	if certificate != nil {
		carried, acceptances = "yes", len(certificate.Acceptances)
	}

	return fmt.Sprintf(
		"backup %s account=%s round=%s vault=%s attempt=%s "+
			"recovery_keys=%d certificate=%s acceptances=%d backups=%d attestations=%d parts=%d",
		f.classText(), f.AccountID, f.RoundID, f.VaultID, attemptID,
		keys, carried, acceptances, backups, len(f.Attestations), parts,
	)
}

// keyOf is the key of the frame's class and account followed by parts.
func (f BackupFrame) keyOf(parts ...string) BackupKey {
	return BackupKey(strings.Join(append([]string{string(f.Class), f.AccountID.String()}, parts...), ":"))
}

// classText is the class when it is one of the known ones, so a value the
// node did not set itself is never echoed.
func (f BackupFrame) classText() string {
	if f.Class.IsValid() {
		return string(f.Class)
	}

	return "invalid"
}

// MaxInventoryEntries is the most copies one inventory lists, the
// contract's bound. A node that holds more copies of the account sends no
// list rather than one cut short.
const MaxInventoryEntries = 1024

// InventoryList is the node's list of the backup copies it holds of one
// account in one vault, read at one moment: each copy by its seat and its
// backup hash, and nothing else. It is unsigned and states only what the node
// holds.
type InventoryList struct {
	VaultID   ids.VaultID
	AccountID ids.AccountID
	Backups   []InventoryEntry
}

// InventoryEntry names one copy an inventory lists.
type InventoryEntry struct {
	Seat       string
	BackupHash string
}

// FrameVerdict is what the backup strand logs about a frame it handled:
// whether the frame was refused, and why, in the node's own closed set of
// words for a backup round's or a transfer's refusal, never in bytes the hub
// sent. A refused frame may still carry an answer, which is sent.
type FrameVerdict struct {
	Refused bool
	Reason  string
}
