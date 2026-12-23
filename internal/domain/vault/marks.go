package vault

import (
	"bytes"
	"slices"

	"github.com/vilna-io/vks-core/canonical"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// AcceptanceMarks are what the node's managers confirm, with the
// administrators of the other participants, before they accept a later
// version of a vault: the version's hash, that every new holder's
// fingerprints are the ones that holder's node shows, the participants the
// version removes, and the accounts that lose signing once it is in force.
//
// An acceptance is signed only when each mark equals what the node computes
// itself; the marks are then recorded by their digest in the acceptance's
// audit event, not on the invitation, which records what was signed.
type AcceptanceMarks struct {
	VersionHash string
	NewHolders  bool
	Removed     []ids.SignerID
	Accounts    []ids.AccountID
}

// marksDomain separates the digest of the marks from every hash the node
// signs or publishes.
const marksDomain canonical.Domain = "VKS_SIGNER_ACCEPTANCE_MARKS_V1"

// Digest names the marks together with the acceptance they were given for,
// in the form of every audit payload. The participants and the accounts are
// sets: each is digested ascending, every member once, so the order the
// managers listed them in does not change the digest.
func (m AcceptanceMarks) Digest(acceptanceHash string) string {
	removed := make([][16]byte, 0, len(m.Removed))
	for _, id := range m.Removed {
		removed = append(removed, [16]byte(id.UUID()))
	}

	accounts := make([][16]byte, 0, len(m.Accounts))
	for _, id := range m.Accounts {
		accounts = append(accounts, [16]byte(id.UUID()))
	}

	var newHolders uint64
	if m.NewHolders {
		newHolders = 1
	}

	encoded := canonical.New().
		String(m.VersionHash).
		String(acceptanceHash).
		Uint64(newHolders).
		Nested(idSet(removed)).
		Nested(idSet(accounts)).
		Finish()

	return canonical.HashString(marksDomain, encoded)
}

// idSet encodes a set of ids ascending, each once.
func idSet(members [][16]byte) []byte {
	sorted := slices.Clone(members)
	slices.SortFunc(sorted, func(a, b [16]byte) int { return bytes.Compare(a[:], b[:]) })
	sorted = slices.Compact(sorted)

	return canonical.New().Repeated(len(sorted), func(index int, sub *canonical.Encoder) {
		sub.Bytes(sorted[index][:])
	}).Finish()
}

// SameMembers reports whether two lists name the same members: every member
// of one is in the other. Order and repetition do not count, so a member
// listed twice never stands in for one left out. It takes time linear in the
// lists, which nothing bounds but the request size.
func SameMembers[T comparable](a, b []T) bool {
	inA := make(map[T]struct{}, len(a))
	for _, member := range a {
		inA[member] = struct{}{}
	}

	inB := make(map[T]struct{}, len(b))
	for _, member := range b {
		if _, ok := inA[member]; !ok {
			return false
		}

		inB[member] = struct{}{}
	}

	return len(inA) == len(inB)
}
