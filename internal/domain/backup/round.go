package backup

import (
	"time"

	"github.com/gokern/null"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// uuidVersion7 and the RFC 4122 variant bits are the only round id form a
// node admits. The version is the high nibble of byte 6, the variant the two
// high bits of byte 8.
const (
	uuidVersion7      = 0x7
	variantMask       = 0xc0
	variantRFC4122    = 0x80
	versionByte       = 6
	variantByte       = 8
	timestampBytes    = 6
	versionNibbleBits = 4
	byteBits          = 8
)

// Target is what a confirmed round makes the account's copies restorable
// under: the vault version, the recovery key set and the account
// certificate.
type Target struct {
	VaultHash       string
	KeySetHash      string
	CertificateHash string
}

// Key is the target as one string, its three hashes separated by a space.
// A hash carries no space, so two targets share a key only when they are
// equal.
func (t Target) Key() string {
	return t.VaultHash + " " + t.KeySetHash + " " + t.CertificateHash
}

// AccountRounds is the node's backup record of one account: the greatest
// round id it saw, and the newest round it confirmed with that round's
// target, across every version of the vault.
type AccountRounds struct {
	AccountID        ids.AccountID
	VaultID          ids.VaultID
	GreatestRoundID  ids.RoundID
	ConfirmedRoundID null.Null[ids.RoundID]
	ConfirmedTarget  null.Null[string]
}

// Round is one backup round of an account as the node keeps it: the vault
// version and the recovery key set it runs under, the account certificate
// (its file kept only by a holder that does not hold the account), and how
// far the node got. OwnCopy is the node's own signed copy when it publishes
// one; Attestation is its signed attestation from attested on; Result holds
// the holders' attestations that confirmed it.
type Round struct {
	AccountID       ids.AccountID
	RoundID         ids.RoundID
	VaultID         ids.VaultID
	VaultHash       string
	KeySet          artifacts.RecoveryKeySet
	CertificateHash string
	CertificateFile []byte
	State           RoundState
	OwnCopy         *Signed
	Attestation     *Signed
	Result          []SignedAttestation
	StartedAt       time.Time
	AttestedAt      null.Null[time.Time]
	ConfirmedAt     null.Null[time.Time]
}

// Target is the round's target; the key set is named by its hash.
func (r Round) Target() Target {
	return Target{VaultHash: r.VaultHash, KeySetHash: r.KeySet.Hash(), CertificateHash: r.CertificateHash}
}

// CheckRoundID judges a round id a hub started a round under, against the
// greatest round id the node saw for the account (the zero id when it saw
// none), at now by the node's clock. It reports true when the id is
// admissible, and otherwise the refusal:
//
//   - round_id_invalid: the nil id, or an id that is not a UUIDv7 of the
//     RFC 4122 variant;
//   - round_id_ahead: the id's millisecond time, its first 48 bits, lies
//     more than MaxRoundIDLead after now;
//   - round_id_lower: the id is not greater, as bytes, than greatest.
//
// An id from the far past is not refused for its time: only its order
// against greatest matters.
func CheckRoundID(id, greatest ids.RoundID, now time.Time) (Refusal, bool) {
	if !wellFormed(id) {
		return RefusalRoundIDInvalid, false
	}

	var millis int64
	for _, part := range id[:timestampBytes] {
		millis = millis<<byteBits | int64(part)
	}

	if millis > now.UnixMilli()+MaxRoundIDLead.Milliseconds() {
		return RefusalRoundIDAhead, false
	}

	if !greatest.IsZero() && id.Compare(greatest) <= 0 {
		return RefusalRoundIDLower, false
	}

	return "", true
}

// wellFormed reports whether id is a non-nil UUIDv7 of the RFC 4122 variant.
func wellFormed(id ids.RoundID) bool {
	if id.IsZero() {
		return false
	}

	return id[versionByte]>>versionNibbleBits == uuidVersion7 && id[variantByte]&variantMask == variantRFC4122
}
