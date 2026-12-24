package backup

import "errors"

// ErrInvalidResult reports stored bytes DecodeResult will not read as a
// round's result: they are not the encoding EncodeResult writes.
var ErrInvalidResult = errors.New("the bytes are not a backup round result")

// ErrRoundNotInState reports that a stored round was not moved forward: the
// node holds no such round, or the round is not in the state the move starts
// from (a started round is attested, an attested round is confirmed, and a
// round never moves back or skips a state).
var ErrRoundNotInState = errors.New("the backup round is not in the state the move starts from")
