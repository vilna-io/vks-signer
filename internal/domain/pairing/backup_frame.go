package pairing

import (
	"fmt"
	"strings"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// BackupClass names one frame the session's backup strand handles: the hub's
// abort of an attempt, offered to the strand as the abort of a transfer try it
// may name.
//
// ENUM(try_abort)
//
//go:generate go tool go-enum --values
type BackupClass string

// CertificateFrame is an account certificate as a frame carries it: its
// canonical bytes and its participants' signed acceptances beside them.
type CertificateFrame struct {
	Canonical   []byte
	Acceptances []SignedArtifact
}

// BackupFrame is one frame of the backup lane as the session hands it on:
// for try_abort, Abort is the hub's abort of the attempt, which names no
// vault version. AccountID only finds the try; nothing here overrides what the
// node stored.
type BackupFrame struct {
	Class     BackupClass
	AccountID ids.AccountID
	Abort     *CeremonyAbort
}

// BackupKey identifies the work one backup frame asks for: for a try abort its
// class, account and attempt. A queue holding a frame replaces it with a
// later one under the same key.
type BackupKey string

// Key returns the frame's class and the ids that name its work, separated
// by colons: the account and attempt of a try abort.
// A class this build does not declare is keyed under InvalidBackupKeyClass,
// so it shares no key with a declared class.
func (f BackupFrame) Key() BackupKey {
	switch f.Class {
	case BackupClassTryAbort:
		return f.keyOf(f.attemptID().String())
	default:
		return BackupKey(InvalidBackupKeyClass + ":" + f.AccountID.String() + ":" + f.attemptID().String())
	}
}

// InvalidBackupKeyClass names, in its key and as its turn, a frame whose
// class this build does not declare.
const InvalidBackupKeyClass = "invalid"

// accountTurnPrefix starts the turn of a frame that takes its turn by its
// account.
const accountTurnPrefix = "account:"

// Turn names the set of frames a queue serves in turn with the others: the
// account of a try abort, since it names no version; and
// InvalidBackupKeyClass for a class this build does not declare.
func (f BackupFrame) Turn() string {
	switch f.Class {
	case BackupClassTryAbort:
		return accountTurnPrefix + f.AccountID.String()
	default:
		return InvalidBackupKeyClass
	}
}

// String renders the frame for a log line: its class and its ids, never a
// byte or a hash the hub sent.
func (f BackupFrame) String() string {
	return fmt.Sprintf("backup %s account=%s attempt=%s", f.classText(), f.AccountID, f.attemptID())
}

// attemptID is the attempt the frame's abort names, or the zero id when it
// carries none.
func (f BackupFrame) attemptID() ids.AttemptID {
	if f.Abort == nil {
		return ids.AttemptID{}
	}

	return f.Abort.AttemptID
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
