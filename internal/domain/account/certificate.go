package account

import (
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// SignedBytes is an encoded signed artifact as the node stores and answers
// it, with the sha256:<hex> of the bytes.
type SignedBytes struct {
	Bytes []byte
	Hash  string
}

// SignedArtifact is a canonical artifact with the identity signature over
// it, both halves as exact bytes.
type SignedArtifact struct {
	Canonical []byte
	Signature []byte
}

// CertificateRow is the node's record of one account certificate at one key
// epoch: the certificate hash with the vault version it stands in, the
// node's own acceptance of it, the final certificate file once the node holds
// it and the node's signed statement that it stored that file. Acceptance is
// nil for a certificate the node signed no acceptance of: a base a new holder
// stores, or a final it holds no seat in. File is nil until the node holds
// the final, and Stored is set only beside a File. AcceptedAt is set with
// Acceptance and StoredAt with File.
type CertificateRow struct {
	AccountID       ids.AccountID
	KeyEpoch        int64
	VaultID         ids.VaultID
	VaultHash       string
	CertificateHash string
	File            []byte
	Acceptance      *SignedBytes
	Stored          *SignedArtifact
	AcceptedAt      time.Time
	StoredAt        time.Time
}

// Counts are the node's three window counts of one account at one instant:
// the change runs it admitted, the self-tests it adopted and the acceptances
// it signed within each count's window. A count whose window ended is zero.
type Counts struct {
	Runs        int32
	SelfTests   int32
	Acceptances int32
}

// The budgets of one account's window counts (Counts), each the most the
// node takes within one window of its count.
const (
	// MaxRunsPerCount is the most change runs of one account the node admits.
	MaxRunsPerCount int32 = 32
	// MaxSelfTestsPerCount bounds the self-tests of one account the node
	// adopts: one per minimal quorum of the version that contains the node,
	// per run, and a version of five participants has at most ten minimal
	// quorums.
	MaxSelfTestsPerCount int32 = 10 * MaxRunsPerCount
	// MaxAcceptancesPerCount is the most acceptances of one account above key
	// epoch 0 the node signs within one count's life. It bounds the audit
	// chain, which gains one event per acceptance, and how fast a hub that
	// colludes with one holder can raise the node's floor: on that holder's word
	// one acceptance raises it by at most transfer.SpentEpochReach plus
	// transfer.EpochWindow, so the 16 of one count raise it by at most
	// 16 × (2^32 + 16). Two counts can meet at one's end, so a short span can
	// hold twice as many; over time the rate is 16 per AcceptanceCountLifetime,
	// and the greatest storable key epoch stays out of reach for millions of
	// years.
	MaxAcceptancesPerCount int32 = 16
)

// RunCountLifetime is how long the count of an account's change runs lasts
// from the first run it counts, as AcceptanceCountLifetime does for
// acceptances: the node's own life, never extended, after which the count
// counts as none and the next run starts a new one.
const RunCountLifetime = 30 * 24 * time.Hour

// SelfTestCountLifetime is how long the count of an account's self-tests
// lasts from the first self-test it counts, as RunCountLifetime does for
// change runs: the node's own life, never extended.
const SelfTestCountLifetime = 30 * 24 * time.Hour
