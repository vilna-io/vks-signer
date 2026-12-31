package pairing

import (
	"fmt"
	"strings"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// BackupClass names one frame the session's backup strand handles: a backup
// frame a hub sends about a round of an account -- the start of the round
// with the recovery keys and the account certificate, the holders' copies of
// their shares, and the round's result -- or the hub's abort of an attempt,
// offered to the strand as the abort of a transfer try it may name.
//
// ENUM(round_start, share_backups, round_result, try_abort)
//
//go:generate go tool go-enum --values
type BackupClass string

// CertificateFrame is an account certificate as a backup frame carries it:
// its canonical bytes and its participants' signed acceptances beside them.
type CertificateFrame struct {
	Canonical   []byte
	Acceptances []SignedArtifact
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
//     round and no vault version.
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
}

// BackupKey identifies the work one backup frame asks for: its class,
// account and round; for a try abort its account and attempt. A queue
// holding a frame replaces it with a later one under the same key.
type BackupKey string

// Key returns the frame's class and the ids that name its work, separated
// by colons: the account and round of a round frame, and the account and
// attempt of a try abort.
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

// Turn names the set of frames a queue serves in turn with the others: a
// round frame's vault version; the account of a try abort, since it names
// no version; and InvalidBackupKeyClass for a class this build does not
// declare.
func (f BackupFrame) Turn() string {
	switch f.Class {
	case BackupClassRoundStart, BackupClassShareBackups, BackupClassRoundResult:
		return f.VaultHash
	case BackupClassTryAbort:
		return accountTurnPrefix + f.AccountID.String()
	default:
		return InvalidBackupKeyClass
	}
}

// String renders the frame for a log line: its class, its ids and how many of
// each thing it carries, never a byte, a hash or a seat the hub sent.
func (f BackupFrame) String() string {
	var attemptID ids.AttemptID
	if f.Abort != nil {
		attemptID = f.Abort.AttemptID
	}

	carried, acceptances := "no", 0
	if f.Certificate != nil {
		carried, acceptances = "yes", len(f.Certificate.Acceptances)
	}

	return fmt.Sprintf(
		"backup %s account=%s round=%s vault=%s attempt=%s "+
			"recovery_keys=%d certificate=%s acceptances=%d backups=%d attestations=%d",
		f.classText(), f.AccountID, f.RoundID, f.VaultID, attemptID,
		len(f.RecoveryKeys), carried, acceptances, len(f.Backups), len(f.Attestations),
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

// FrameVerdict is what the backup strand logs about a frame it handled:
// whether the frame was refused, and why, in the node's own closed set of
// words for a backup round's or a transfer's refusal, never in bytes the hub
// sent. A refused frame may still carry an answer, which is sent.
type FrameVerdict struct {
	Refused bool
	Reason  string
}
