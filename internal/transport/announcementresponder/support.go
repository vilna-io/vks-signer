package announcementresponder

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"
	"github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/support"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
)

// hubRefusedError is how an attempt ends when the paired Hub refused this
// build's release with a refusal that verified. It is not process-terminal:
// the release cannot change while the process runs, but the Hub's policy can,
// so the supervisor keeps the process up and asks again after
// Config.HubRefusedRetry instead of at the reconnect backoff.
type hubRefusedError struct{ refusal pairing.SupportRefusal }

func (e hubRefusedError) Error() string {
	return fmt.Sprintf("the Hub refused this release: minimum release %s, reason %q",
		e.refusal.MinimumRelease, e.refusal.Reason)
}

// answerRecordBound bounds each write of what the Hub answered in a
// handshake: its verdict on the name, and its answer to the release. Each
// write gets the whole bound of its own rather than what the handshake left,
// and the bound is short because the connect phase waits on it.
const answerRecordBound = 5 * time.Second

// errRefusalUnverified is the leaf of every refusal this signer does not act
// on. Such a refusal is one failed connection attempt and nothing more.
var errRefusalUnverified = errors.New("the Hub's refusal did not verify")

// refuse handles an UpdateRequired received in place of the Hub's hello. A
// refusal that verifies is recorded and ends the attempt as refused; one that
// does not is an ordinary failed attempt, with nothing recorded.
func (s *Supervisor) refuse(
	ctx context.Context,
	frame pairing.HubFrame,
	pinned *pairing.HubPairing,
	metadata domainsigner.Identity,
	challenge []byte,
) error {
	if frame.UpdateRequired == nil {
		return werr.Wrapf(errRefusalUnverified, "the refusal frame carries no refusal")
	}

	refusal, err := verifyRefusal(*frame.UpdateRequired, pinned, metadata, challenge)
	if err != nil {
		return err
	}

	//nolint:exhaustruct_v5 // a refusal: the admission arm stays unset.
	s.recordAnswer(ctx, pinned.HubID, pairing.SupportAnswer{Refusal: refusal, ObservedAt: s.clock()})
	s.fetchPolicy(ctx, pinned)

	return hubRefusedError{refusal: *refusal}
}

// verifyRefusal decides whether a refusal is the paired Hub's answer to the
// hello this attempt sent, in this order:
//
//  1. the signed body is rebuilt from the frame's content and the values this
//     signer already holds -- the pinned Hub id and its own signer id --
//     never from the ids the frame claims, so a refusal signed for another
//     signer or Hub cannot verify here;
//  2. Validate refuses content the refusal format forbids, so a malformed
//     refusal is named as malformed rather than as a signature failure;
//  3. Verify checks that it answers this attempt's challenge nonce and that
//     the pinned Hub key signed it;
//  4. the ids the frame claims must be the pinned Hub and this signer.
//
// Any failure is wrapped around errRefusalUnverified and is never terminal: a
// forged or replayed refusal must not end the process, and must not slow the
// next attempt either.
func verifyRefusal(
	frame pairing.UpdateRequired,
	pinned *pairing.HubPairing,
	metadata domainsigner.Identity,
	challenge []byte,
) (*pairing.SupportRefusal, error) {
	body := support.Refusal{
		Version:           support.RefusalVersion,
		HubID:             pinned.HubID.UUID(),
		SignerID:          metadata.SignerID.UUID(),
		HelloNonce:        frame.HelloNonce,
		MinimumRelease:    frame.MinimumRelease,
		Reason:            frame.Reason,
		Detail:            frame.Detail,
		SentAtUnixMs:      frame.SentAtUnixMs,
		IdentitySignature: frame.IdentitySignature,
	}

	err := body.Validate()
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errRefusalUnverified, err), "validating the Hub's refusal")
	}

	err = body.Verify(identity.PublicKey(pinned.IdentityPublicKey), challenge)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errRefusalUnverified, err), "verifying the Hub's refusal")
	}

	switch {
	case frame.HubID != pinned.HubID:
		return nil, werr.Wrapf(errRefusalUnverified,
			"the refusal names hub %s, this signer is paired with %s", frame.HubID, pinned.HubID)
	case frame.SignerID != metadata.SignerID:
		return nil, werr.Wrapf(errRefusalUnverified,
			"the refusal is addressed to signer %s, this signer is %s", frame.SignerID, metadata.SignerID)
	}

	return &pairing.SupportRefusal{
		MinimumRelease: body.MinimumRelease,
		Reason:         body.Reason,
		Detail:         body.Detail,
	}, nil
}

// recordAdmission records the Hub's answer carried by a hello that verified.
func (s *Supervisor) recordAdmission(ctx context.Context, hubID ids.HubID, hello pairing.HubHello) {
	//nolint:exhaustruct_v5 // an admission: the refusal arm stays unset.
	s.recordAnswer(ctx, hubID, pairing.SupportAnswer{
		Admission:  &pairing.SupportAdmission{HubRelease: hello.HubRelease, Status: hello.Support},
		ObservedAt: s.clock(),
	})
}

// recordAnswer stores the Hub's answer beside the announcement it answered,
// for the API process to show. It is information for the operator, not a
// decision this signer takes, so a failure is logged and changes nothing
// else: the session still serves, and a refusal still waits the refused
// interval. The next handshake records again. The write runs under
// answerRecordBound, so a slow database cannot hold the connect phase open.
func (s *Supervisor) recordAnswer(ctx context.Context, hubID ids.HubID, answer pairing.SupportAnswer) {
	ctx, cancel := context.WithTimeout(ctx, answerRecordBound)
	defer cancel()

	err := s.deps.Support.RecordAnswer(ctx, hubID, s.deps.Announcement, answer)
	if err != nil {
		log.Warn().Err(err).
			Msg("recording the Hub's answer to this build's release failed; the next handshake records it again")
	}
}

// awaitRefusedRetry waits out the refused interval, reporting false when the
// process stopped instead. The one Info line per refused attempt names what
// the Hub asks for. The detail is the Hub's text, already bounded to
// support.MaxDetailBytes of valid UTF-8 by the refusal's validation.
func (s *Supervisor) awaitRefusedRetry(ctx context.Context, refused hubRefusedError) bool {
	if s.halted(ctx) {
		return false
	}

	log.Info().
		Str("minimum_release", refused.refusal.MinimumRelease.String()).
		Str("reason", string(refused.refusal.Reason)).
		Str("detail", refused.refusal.Detail).
		Dur("retry_in", s.deps.Config.HubRefusedRetry).
		Msg("the Hub refused this release, connecting again after the refused interval")

	s.status.set(StatusBackoff)

	return sleepFor(ctx, s.deps.Config.HubRefusedRetry)
}
