package backup

import "time"

// The bounds on what a hub can make this node keep or compute for backups,
// and the delays the node waits by its own clock.
const (
	// MaxUnconfirmedRounds is how many attested rounds of an account's
	// current vault version and of the account certificate a round runs
	// under the node stores, whatever their order against the newest round
	// it confirmed. Once that many hold copies, a start of a further round
	// of the version under that certificate is refused (RefusalRoundLimit)
	// until one of them is confirmed or left without a copy: a confirmed
	// round is not counted, and a round left without a copy is deleted. The
	// rounds of a certificate the account left are not counted against the
	// certificate it runs under. The limit is the node's own bound and does
	// not depend on how many rounds a hub starts.
	MaxUnconfirmedRounds = 8

	// IssueRaiseInterval is the shortest time, by the node's clock, between
	// the node accepting one recovery key issue of a participant and
	// accepting a higher one. A hub cannot make the node follow a fast chain
	// of issues.
	IssueRaiseInterval = 12 * time.Hour

	// MaxRoundIDLead is how far ahead of the node's clock a round id's
	// UUIDv7 time may lie. A round id further ahead would put every honest
	// round after it below the greatest id the node saw.
	MaxRoundIDLead = 24 * time.Hour

	// MaxRecoveryKeyCanonicalBytes is the longest canonical recovery key
	// announcement a frame may carry: a public key at its contract bound of
	// 1024 bytes and a held-issue list fit well within it.
	MaxRecoveryKeyCanonicalBytes = 2048

	// MaxAttestationCanonicalBytes is the longest canonical backup
	// attestation a frame may carry.
	MaxAttestationCanonicalBytes = 2048

	// MaxShareBackupCanonicalBytes is the longest canonical share backup a
	// frame may carry, the contract's bound: a ciphertext of at most 256 KiB
	// with room for the rest of the artifact.
	MaxShareBackupCanonicalBytes = 270336

	// MaxResultCanonicalBytes is the longest stored result of a round: the
	// most attestations a vault has participants, each at its bounds, fit
	// well within it.
	MaxResultCanonicalBytes = 16384

	// KeyPassBatch is the most recovery keys one pass over the vaults
	// issues.
	KeyPassBatch = 16

	// InventoryInterval is the window, by the node's clock, within which the
	// node answers a bounded number of inventory requests, whatever session
	// they arrive on.
	InventoryInterval = 30 * time.Second
)
