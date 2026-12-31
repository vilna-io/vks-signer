package announcementresponder

import (
	"sync/atomic"

	"github.com/rs/zerolog/log"
)

// selfTestDropLogBudget is how many frames of one kind the hub can send as
// often as it likes -- an activation request whose challenge does not decode,
// an intent the decode gate refuses -- one process describes in full; past
// it, every selfTestDropLogInterval-th is.
const (
	selfTestDropLogBudget   = 8
	selfTestDropLogInterval = 1024
)

// selfTestDrops counts, for the budget of their log lines, the activation
// requests whose challenge does not decode and the intents the decode gate
// refuses.
type selfTestDrops struct {
	undecodable atomic.Int64
	intents     atomic.Int64
}

// undecodableChallenge logs, within the budget, an activation request whose
// challenge does not decode. Such a request names neither its account nor its
// key epoch, and a hub can send it as often as it likes. It is a warning: an
// honest hub never sends one, so an operator should see that the hub does.
func (d *selfTestDrops) undecodableChallenge() {
	count, speak := within(&d.undecodable)
	if !speak {
		return
	}

	log.Warn().Str("reason", "challenge_invalid").Int64("seen_so_far", count).
		Msg("an activation request whose challenge does not decode was left unanswered")
}

// within counts one request on seen, reporting the running total and
// whether the budget lets its line be written: the first
// selfTestDropLogBudget, then every selfTestDropLogInterval-th.
func within(seen *atomic.Int64) (int64, bool) {
	count := seen.Add(1)

	return count, count <= selfTestDropLogBudget || count%selfTestDropLogInterval == 0
}
