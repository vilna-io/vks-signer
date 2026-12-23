package backup

import "errors"

// ErrInvalidResult reports stored bytes DecodeResult will not read as a
// round's result: they are not the encoding EncodeResult writes.
var ErrInvalidResult = errors.New("the bytes are not a backup round result")
