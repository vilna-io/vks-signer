package account

import (
	"time"

	"github.com/gokern/null"
)

// MaxAcceptanceBytes bounds the encoded signed acceptance the node stores and
// answers for one account.
const MaxAcceptanceBytes = 2048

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
const MaxAcceptancesPerCount = 16

// AcceptanceCountLifetime is how long the count of an account's acceptances
// lasts from the first acceptance it counts. The life is the node's own: it
// is never extended, nothing the hub sends ends it early, and replacing
// tries or giving them short windows does not start it again. Past its end
// the count counts as none, and the next acceptance starts a new one.
const AcceptanceCountLifetime = 30 * 24 * time.Hour

// AcceptanceCountEnd is the end of a count of acceptances first taken at
// taken.
func AcceptanceCountEnd(taken time.Time) time.Time {
	return taken.Add(AcceptanceCountLifetime)
}

// AcceptanceVerdict is what the node does with a certificate it is asked to
// accept, judged against its stored certificates of the account.
//
// ENUM(sign, resend, refuse)
//
//go:generate go tool go-enum --values
type AcceptanceVerdict string

// JudgeAcceptance decides whether the node may accept the certificate of
// keyEpoch with certificateHash, from the row it stores at that key epoch,
// if any, and its floor: the greatest key epoch it signed an acceptance of,
// absent when it signed none. The node signs one acceptance per account and
// key epoch, and only above its floor. A stored row decides first: the node
// sends its acceptance again for the certificate it accepted there, and
// refuses another certificate, or one it stored without accepting. Without a
// row it signs above the floor and refuses at or below it. How far above the
// floor an epoch may lie is not this rule's to bound.
func JudgeAcceptance(
	stored *CertificateRow, floor null.Null[uint64], keyEpoch uint64, certificateHash string,
) AcceptanceVerdict {
	switch {
	case stored != nil && stored.Acceptance != nil && stored.CertificateHash == certificateHash:
		return AcceptanceVerdictResend
	case stored != nil:
		return AcceptanceVerdictRefuse
	case !floor.Valid || keyEpoch > floor.Val:
		return AcceptanceVerdictSign
	default:
		return AcceptanceVerdictRefuse
	}
}
