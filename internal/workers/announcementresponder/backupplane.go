package announcementresponder

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/backup"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// BackupRounds is the node's part in the backup rounds a hub runs: one stage
// per frame class. Each answers the outcome of the frame -- the signed
// artifact to send, a refusal of the frame, or neither when there is nothing
// to send -- and an error for the node's own failure, after which the same
// frame repeated is handled again.
//
// Implemented by internal/app/backupservice.Rounds.
type BackupRounds interface {
	Start(ctx context.Context, frame pairing.BackupFrame) (backup.Outcome, error)
	Verify(ctx context.Context, frame pairing.BackupFrame) (backup.Outcome, error)
	Confirm(ctx context.Context, frame pairing.BackupFrame) (backup.Outcome, error)
}

// RecoveryKeys is the node's recovery keys: IssueDue issues the keys that are
// due, handling at most limit vaults per pass, and Newest hands out the
// newest key of every vault the node would still issue one for. Both may
// return keys beside an error, which names the vaults that failed.
//
// Implemented by internal/app/backupservice.Keys.
type RecoveryKeys interface {
	IssueDue(ctx context.Context, limit int) ([]backup.OwnKey, error)
	Newest(ctx context.Context) ([]backup.OwnKey, error)
}

// BackupSession is the backup plane of one session, as the session's backup
// strand drives it, one call at a time. Besides the frames of backup rounds
// the strand hands it the hub's aborts of attempts, as try aborts.
//
// Handle hands one backup frame to its stage and returns the frame to send,
// if any, with the verdict the strand logs: a refused frame may still be
// answered, with the error frame naming its attempt. An error is the node's
// own failure, and may come beside an answer that stands. KeyPass issues the
// recovery keys that are due and announces on the session each key the
// session has not announced yet.
type BackupSession interface {
	Handle(ctx context.Context, frame pairing.BackupFrame) (*pairing.SignerFrame, pairing.FrameVerdict, error)
	KeyPass(ctx context.Context) error
}

// BackupPlaneParams is NewBackupPlane's argument. Announced reports whether
// this build's hello announces share backups.
type BackupPlaneParams struct {
	Announced bool
	Rounds    BackupRounds
	Keys      RecoveryKeys
	Transfers Transfers
}

// BackupPlane is how the node takes part in share backups through whichever
// session is attached: each session attaches its own backup session, which
// remembers the keys it announced in that session and nothing else.
//
// Until the hello announces share backups the plane takes no part at all: it
// drops every backup frame without a word, issues no key and announces none.
// A hub that sends backup frames to a node that did not announce them is
// told nothing, as it is told nothing about any other frame it should not
// have sent. A try abort is dropped the same way.
type BackupPlane struct {
	announced bool
	rounds    BackupRounds
	keys      RecoveryKeys
	transfers Transfers
}

// NewBackupPlane composes the backup plane.
func NewBackupPlane(p BackupPlaneParams) *BackupPlane {
	return &BackupPlane{announced: p.Announced, rounds: p.Rounds, keys: p.Keys, transfers: p.Transfers}
}

// Attach starts the backup session of one session: the set of vaults whose
// recovery key it announced starts empty, so the first key pass announces
// every key the node holds. The link's waiting path carries the
// announcements; it is the session's backup strand that waits on it.
func (p *BackupPlane) Attach(link Link) BackupSession {
	return &backupSession{plane: p, link: link, announced: make(map[ids.VaultID]uint64)}
}

// backupSession is one session's backup plane. Only the session's backup
// strand calls it, one call at a time, so its memory needs no lock.
type backupSession struct {
	plane *BackupPlane
	link  Link
	// announced is the issue of the key announced in this session, by vault.
	// It holds one entry per vault the node holds a key for, no more.
	announced map[ids.VaultID]uint64
}

// Handle hands frame to the stage of its class. An answer of a round start
// is the node's copy, sent as a share backup; an answer of a round's copies
// is its attestation. A result and a try abort are never answered, and a
// refused round frame gets no answer either (roundFrame).
func (s *backupSession) Handle(
	ctx context.Context, frame pairing.BackupFrame,
) (*pairing.SignerFrame, pairing.FrameVerdict, error) {
	var none pairing.FrameVerdict

	if !s.plane.announced {
		return nil, none, nil
	}

	switch frame.Class {
	case pairing.BackupClassRoundStart, pairing.BackupClassShareBackups, pairing.BackupClassRoundResult,
		pairing.BackupClassTryAbort:
		return s.roundFrame(ctx, frame)
	default:
		return nil, none, werr.Wrapf(errorz.BackendFailure, "the backup plane was handed a frame of no class")
	}
}

// KeyPass issues the keys that are due, at most backup.KeyPassBatch vaults
// per pass, and announces each issued key at once; then it announces the
// newest key of every vault this session has not announced yet. A key the
// link did not take is not taken as announced, so the next pass sends it
// again. A failure to issue or to read does not stop the rest of the pass:
// KeyPass announces what it has and returns the failures joined.
func (s *backupSession) KeyPass(ctx context.Context) error {
	if !s.plane.announced {
		return nil
	}

	issued, issueErr := s.plane.keys.IssueDue(ctx, backup.KeyPassBatch)
	for _, key := range issued {
		s.announce(ctx, key)
	}

	newest, newestErr := s.plane.keys.Newest(ctx)
	for _, key := range newest {
		issue, sent := s.announced[key.VaultID]
		if sent && issue == key.Issue {
			continue
		}

		s.announce(ctx, key)
	}

	err := errors.Join(issueErr, newestErr)
	if err != nil {
		return werr.Wrapf(err, "running a recovery key pass")
	}

	return nil
}

// roundFrame runs a round frame or a try abort at its stage and answers the
// stage's artifact, if any, as the frame its class answers with.
func (s *backupSession) roundFrame(
	ctx context.Context, frame pairing.BackupFrame,
) (*pairing.SignerFrame, pairing.FrameVerdict, error) {
	var none pairing.FrameVerdict

	outcome, kind, err := s.stage(ctx, frame)
	if err != nil {
		return nil, none, err
	}

	verdict := pairing.FrameVerdict{Refused: outcome.Refused, Reason: ""}
	if outcome.Refused {
		verdict.Reason = outcome.Reason.String()
	}

	if outcome.Refused || outcome.Answer == nil {
		return nil, verdict, nil
	}

	if kind == pairing.SignerFrameUnknown {
		return nil, none, werr.Wrapf(errorz.BackendFailure, "a round result has no answer to send")
	}

	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	answer := &pairing.SignerFrame{
		Kind: kind,
		Artifact: &pairing.SignedArtifact{
			Canonical: outcome.Answer.Canonical, IdentitySignature: outcome.Answer.IdentitySignature,
		},
	}

	return answer, verdict, nil
}

// stage runs the stage of frame's class and names the frame its answer
// travels as: unknown for a result and a try abort, which answer nothing.
func (s *backupSession) stage(
	ctx context.Context, frame pairing.BackupFrame,
) (backup.Outcome, pairing.SignerFrameKind, error) {
	var (
		outcome backup.Outcome
		kind    pairing.SignerFrameKind
		err     error
	)

	switch frame.Class {
	case pairing.BackupClassRoundStart:
		outcome, err = s.plane.rounds.Start(ctx, frame)
		kind = pairing.SignerFrameShareBackup
	case pairing.BackupClassShareBackups:
		outcome, err = s.plane.rounds.Verify(ctx, frame)
		kind = pairing.SignerFrameBackupAttestation
	case pairing.BackupClassRoundResult:
		outcome, err = s.plane.rounds.Confirm(ctx, frame)
		kind = pairing.SignerFrameUnknown
	case pairing.BackupClassTryAbort:
		err = s.abortTry(ctx, frame)
		kind = pairing.SignerFrameUnknown
	default:
		return outcome, kind, werr.Wrapf(errorz.BackendFailure, "the backup plane was handed a frame of no class")
	}

	if err != nil {
		return outcome, kind, werr.Wrapf(err, "handling a backup %s", frame.Class)
	}

	return outcome, kind, nil
}

// abortTry hands the hub's abort to the transfers, which drop the try it
// names, if any.
func (s *backupSession) abortTry(ctx context.Context, frame pairing.BackupFrame) error {
	if frame.Abort == nil {
		return werr.Wrapf(errorz.BackendFailure, "the backup plane was handed a try abort without its abort")
	}

	err := s.plane.transfers.Abort(ctx, *frame.Abort)
	if err != nil {
		return werr.Wrapf(err, "aborting the transfer try")
	}

	return nil
}

// announce sends one key's announcement through the link's waiting path and
// remembers it as announced only when the writer took it.
func (s *backupSession) announce(ctx context.Context, key backup.OwnKey) {
	if ctx.Err() != nil {
		return
	}

	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	frame := pairing.SignerFrame{
		Kind: pairing.SignerFrameRecoveryKeyAnnouncement,
		Artifact: &pairing.SignedArtifact{
			Canonical: key.Announcement.Canonical, IdentitySignature: key.Announcement.IdentitySignature,
		},
	}

	if s.send(ctx, frame) {
		s.announced[key.VaultID] = key.Issue
	}
}

// send hands one frame to the session's writer: through the waiting path
// when the session offers one, and otherwise through the path that never
// waits.
func (s *backupSession) send(ctx context.Context, frame pairing.SignerFrame) bool {
	if s.link.Await != nil {
		return s.link.Await(ctx, frame)
	}

	return s.link.Send != nil && s.link.Send(frame)
}
