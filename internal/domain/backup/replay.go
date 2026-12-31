package backup

import (
	"bytes"
	"time"

	"github.com/gokern/null"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
)

// Replay is the verdict on one recovery key announcement against the newest
// one the node saw from the same signer in the same vault:
//
//   - fresh: the node saw none;
//   - same: the same issue under the same public key, the stored
//     announcement or another signing of it;
//   - raised: a higher issue, at least IssueRaiseInterval after the node
//     accepted the one it holds;
//   - lower: an older issue, a replay of a key its signer has moved on from;
//   - other_key: the same issue under another public key, a conflict the
//     signer itself signed;
//   - too_soon: a higher issue before IssueRaiseInterval has passed.
//
// fresh, same and raised admit the key; the other three refuse it.
//
// ENUM(fresh, same, raised, lower, other_key, too_soon)
//
//go:generate go tool go-enum --values
type Replay string

// OwnKey is one recovery key this node issued for a vault: its issue, the
// public key it announced, the private key sealed under the node's master
// key, and the signed announcement of it.
type OwnKey struct {
	VaultID      ids.VaultID
	Issue        uint64
	PublicKey    []byte
	Sealed       secret.Sealed
	Announcement Signed
	CreatedAt    time.Time
}

// HeldIssues are the recovery key issues each signer of a vault still holds:
// for another holder, the held issues of the newest announcement the node
// verified from it; for the node itself, the issues of its own keys. Each
// list is ascending.
type HeldIssues map[ids.SignerID][]uint64

// SeenKey is the newest recovery key announcement the node verified from one
// participant of a vault: the issue and public key it carries, the issues it
// says its signer holds, the announcement itself, when the node accepted that
// issue (RaisedAt), and when it recorded a conflicting announcement of it.
type SeenKey struct {
	VaultID            ids.VaultID
	SignerID           ids.SignerID
	Issue              uint64
	PublicKey          []byte
	HeldIssues         []uint64
	Announcement       Signed
	RaisedAt           time.Time
	ConflictRecordedAt null.Null[time.Time]
}

// JudgeReplay judges key, an announcement the node verified, against seen,
// the newest one it holds from the same signer in the same vault (nil when it
// holds none), at now by the node's clock.
//
// A missing key, or a key seen is not about (another vault or another
// signer), cannot be compared and is judged lower: it is refused, and it is
// never taken for a conflict the node would record against the signer.
func JudgeReplay(seen *SeenKey, key *artifacts.RecoveryKey, now time.Time) Replay {
	if key == nil {
		return ReplayLower
	}

	if seen == nil {
		return ReplayFresh
	}

	if !seen.about(key) {
		return ReplayLower
	}

	switch {
	case key.Issue < seen.Issue:
		return ReplayLower
	case key.Issue == seen.Issue && bytes.Equal(key.PublicKey, seen.PublicKey):
		return ReplaySame
	case key.Issue == seen.Issue:
		return ReplayOtherKey
	case now.Before(seen.RaisedAt.Add(IssueRaiseInterval)):
		return ReplayTooSoon
	default:
		return ReplayRaised
	}
}

// about reports whether key is from the vault and signer the row is about.
func (s *SeenKey) about(key *artifacts.RecoveryKey) bool {
	return ids.VaultID(key.VaultID) == s.VaultID && ids.SignerID(key.SignerID) == s.SignerID
}
