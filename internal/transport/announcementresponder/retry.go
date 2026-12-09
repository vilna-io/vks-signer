package announcementresponder

import (
	"context"
	"time"

	"github.com/gokern/panics"
	"github.com/gokern/werr/v2"

	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// retryStrand re-offers the retained envelopes of live attempts to the Hub until
// the Hub confirms holding them, one bounded pass at a time.
//
// The worker owns what a pass does and when the next is due (its retry cadence
// survives a reconnect, so a new session does not restart the clock); this strand
// owns the timer. The wait is data-driven, which is why it is a local loop and
// not a fixed cadence: the due time comes from the attachment.
//
// It is a strand of the session's own group like every other one, so a panic in
// a pass is contained and travels in the group's result, where the supervisor
// ends the process through its shutdown sequence: it quarantines pending key
// material and ends the live attempts first, which a bare goroutine's crash does
// not. It waits for the attachment the MPC strand publishes, because the relay is
// published to the session from there, before that strand takes anything.
func (s *session) retryStrand(ctx context.Context) error {
	var attachment workersannouncementresponder.Attachment

	select {
	case attachment = <-s.attached:
	case <-ctx.Done():
		return nil
	}

	for {
		timer := time.NewTimer(attachment.Due())

		select {
		case <-ctx.Done():
			timer.Stop()

			return nil
		case <-timer.C:
		}

		err := panics.CatchError(func() error {
			attachment.Retry()

			return nil
		})
		if err != nil {
			return werr.Wrapf(err, "retrying retained envelopes")
		}
	}
}
