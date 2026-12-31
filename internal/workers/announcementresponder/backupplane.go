package announcementresponder

import (
	"context"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// BackupSession is the backup plane of one session, as the session's backup
// strand drives it, one call at a time: the strand hands it the hub's aborts
// of attempts, as try aborts.
//
// Handle hands one frame to the transfers. A try abort is never answered; an
// error is the node's own failure.
type BackupSession interface {
	Handle(ctx context.Context, frame pairing.BackupFrame) error
}

// BackupPlaneParams is NewBackupPlane's argument.
type BackupPlaneParams struct {
	Transfers Transfers
}

// BackupPlane is how the hub's aborts of attempts reach the transfers through
// whichever session is attached: each session attaches its own backup
// session.
type BackupPlane struct {
	transfers Transfers
}

// NewBackupPlane composes the backup plane.
func NewBackupPlane(p BackupPlaneParams) *BackupPlane {
	return &BackupPlane{transfers: p.Transfers}
}

// Attach starts the backup session of one session.
func (p *BackupPlane) Attach() BackupSession {
	return &backupSession{plane: p}
}

// backupSession is one session's backup plane. Only the session's backup
// strand calls it, one call at a time.
type backupSession struct {
	plane *BackupPlane
}

// Handle hands frame to the stage of its class: a try abort to the
// transfers, which drop the try it names, if any.
func (s *backupSession) Handle(ctx context.Context, frame pairing.BackupFrame) error {
	switch frame.Class {
	case pairing.BackupClassTryAbort:
		return s.abortTry(ctx, frame)
	default:
		return werr.Wrapf(errorz.BackendFailure, "the backup plane was handed a frame of no class")
	}
}

// abortTry hands the hub's abort to the transfers, which drop the try it
// names, if any.
func (s *backupSession) abortTry(ctx context.Context, frame pairing.BackupFrame) error {
	if frame.Abort == nil {
		return werr.Wrapf(errorz.BackendFailure, "the backup plane was handed a try abort without its abort")
	}

	err := s.plane.transfers.Abort(ctx, *frame.Abort)
	if err != nil {
		return werr.Wrapf(err, "handling a backup %s: aborting the transfer try", frame.Class)
	}

	return nil
}
