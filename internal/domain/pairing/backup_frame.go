package pairing

import (
	"fmt"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// BackupClass names one backup frame a hub sends about a round of an
// account: the start of the round with the recovery keys and the account
// certificate, the holders' copies of their shares, and the round's result.
//
// ENUM(round_start, share_backups, round_result)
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
//   - round_result: VaultID, KeySetHash and Attestations.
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
}

// BackupKey identifies the work one backup frame asks for: its class, account
// and round. A queue holding a frame replaces it with a later one under the
// same key.
type BackupKey string

// Key returns the frame's class, account id and round id, separated by
// colons.
func (f BackupFrame) Key() BackupKey {
	return BackupKey(string(f.Class) + ":" + f.AccountID.String() + ":" + f.RoundID.String())
}

// String renders the frame for a log line: its class, its ids and how many of
// each thing it carries, never a byte or a hash the hub sent.
func (f BackupFrame) String() string {
	certificate, acceptances := "no", 0
	if f.Certificate != nil {
		certificate, acceptances = "yes", len(f.Certificate.Acceptances)
	}

	return fmt.Sprintf(
		"backup %s account=%s round=%s vault=%s "+
			"recovery_keys=%d certificate=%s acceptances=%d backups=%d attestations=%d",
		f.classText(), f.AccountID, f.RoundID, f.VaultID,
		len(f.RecoveryKeys), certificate, acceptances, len(f.Backups), len(f.Attestations),
	)
}

// classText is the class when it is one of the known three, so a value the
// node did not set itself is never echoed.
func (f BackupFrame) classText() string {
	if f.Class.IsValid() {
		return string(f.Class)
	}

	return "invalid"
}
