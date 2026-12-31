package announcementresponder

import (
	"encoding/hex"
	"sync"

	"github.com/rs/zerolog/log"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// refusals caches terminal control responses by semantic key and byte-identity
// digest. Reusing an attempt ID with different bytes misses the cache and runs
// the reaction that records the conflict.
//
// The bounded map is shared by control strands and never evicts entries. Once
// full, new answers are not cached and redelivery runs the reaction again.
// Unlike envelope replay protection, this optimization may fail open because
// the reaction remains responsible for admission and conflict detection.
const refusalsCapacity = 512

type refusalMemory struct {
	mu      sync.Mutex
	answers map[pairing.ControlKey]pairing.SignerFrame
}

// memoryKey is the key a refusal is remembered and replayed under, and its
// two shapes are the two branches Control.Key itself takes:
//
//   - an attempt-bearing announcement keys on the Hub-minted attempt id,
//     which says nothing about the bytes announced under it, so the identity
//     digest of the announcement is appended beside the lane key. The digest
//     covers canonical bytes and identity fields, excluding mutable timing,
//     so "same key" implies "same bytes" and a
//     re-announced attempt id with different bytes lands on a different
//     entry and misses.
//   - an announcement without an attempt carries no identifier of its own on
//     the wire, and Control.Key builds that key OUT of the identity digest
//     ("artifact:<hex>"); appending the digest again would carry the same
//     bytes twice in one stored key, so the lane key is used as it stands.
//     Different bytes still miss -- they hash to a different lane key.
//
// Either way the memory key is a superset of the lane's own discrimination:
// one lane key, one family of memory keys, and a redelivery that differs in
// any identity axis never hits another answer's entry.
func memoryKey(control pairing.Control) pairing.ControlKey {
	key := control.Key()

	if control.AttemptID.IsZero() {
		return key
	}

	digest := control.IdentityDigest()

	return pairing.ControlKey(string(key) + ":" + hex.EncodeToString(digest[:]))
}

func (m *refusalMemory) remembered(control pairing.Control) (pairing.SignerFrame, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	frame, ok := m.answers[memoryKey(control)]

	return frame, ok
}

func (m *refusalMemory) remember(control pairing.Control, frame pairing.SignerFrame) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.answers == nil {
		m.answers = make(map[pairing.ControlKey]pairing.SignerFrame)
	}

	if len(m.answers) >= refusalsCapacity {
		return
	}

	m.answers[memoryKey(control)] = frame

	// The boundary is monotone -- entries are never deleted -- so this insert
	// is the one that filled the memory, and the refusal after it is the first
	// this session declines to remember. That makes the warning one-shot
	// without state of its own.
	if len(m.answers) == refusalsCapacity {
		log.Warn().Int("capacity", refusalsCapacity).
			Msg("terminal refusals are no longer remembered this session; redeliveries re-run their reactions")
	}
}

// isRememberedRefusal names which answers may be replayed from memory. The
// rule is conjunctive, and both halves are about the BYTES:
//
//   - the answer names a PERMANENT property of the announced bytes. That is an
//     ALLOW-LIST, not a deny-list, because most answers describe this signer's
//     local, mutable state -- an account not yet admitted or activated, a
//     manager who has not approved, an attempt still finishing, a window still
//     open -- and an answer of that kind must stay retryable: the state moves,
//     and every redelivery has to reach the reaction again. Exactly one answer
//     qualifies, check_failed about an intent: the intent is invalid for the
//     account it names, conflicts with the bytes stored under its id, or has a
//     closed window, and no redelivery of the same bytes can ever be answered
//     differently.
//   - the key the answer would live under includes the bytes' digest
//     (memoryKey), which is what makes "same key" mean "same bytes" at all.
//
// A stream error is the standing example the allow-list refuses:
// CONTROL_OVERLOAD asks the peer to RETRY, so a later redelivery must reach
// the reaction.
func isRememberedRefusal(frame pairing.SignerFrame) bool {
	return frame.Kind == pairing.SignerFrameAnswer && frame.Answer != nil &&
		frame.Answer.Subject.Kind == pairing.AnswerSubjectKindIntent &&
		frame.Answer.Verdict.Refused == pairing.RefusalReasonCheckFailed
}
