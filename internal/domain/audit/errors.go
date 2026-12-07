package audit

import "errors"

// ErrInvalidEvent reports input NewEvent will not turn into a link of the
// chain: an event type outside this signer's vocabulary.
var ErrInvalidEvent = errors.New("an audit event cannot be built from this input")
