package announcementresponder

import (
	"errors"

	"github.com/gokern/panics"
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Failure wrappers distinguish reconnectable session errors from process
// failures. Unclassified transport errors default to reconnectable; trust,
// mandatory-version, and persisted-invariant failures must be classified
// explicitly by the producer that can identify them.

// processTerminalError marks a failure that must end the signer process. A session
// error is not one of these; a trust failure always is.
type processTerminalError struct{ cause error }

func (e processTerminalError) Error() string { return e.cause.Error() }
func (e processTerminalError) Unwrap() error { return e.cause }

// terminal builds a process-terminal failure. The message is a plain,
// unclassified error: nothing outside endsProcess's own errors.As check ever
// reads this cause (grepped), and it never crosses an HTTP boundary, so it
// carries no errorz classification -- there is no public code for it to keep
// in step with.
func terminal(format string, args ...any) error {
	return processTerminalError{cause: werr.Wrapf(errTerminal, format, args...)}
}

// errTerminal is the leaf every terminal failure built by terminal carries.
var errTerminal = errors.New("process-terminal failure")

// terminalWrap marks an existing error as process-terminal.
func terminalWrap(cause error) error {
	return processTerminalError{cause: cause}
}

// endsProcess reports whether err must end the process rather than the
// session.
//
// A recovered panic always does, and that check comes first: a panic inside a
// session task is a bug in this process, and converting it into ordinary
// reconnect noise would hide it behind an infinite retry loop that looks like
// an unreachable Hub. panics.Is finds a panic
// contained anywhere in a joined error, which is what the inner task group
// hands back.
func endsProcess(err error) bool {
	if err == nil {
		return false
	}

	if panics.Is(err) {
		return true
	}

	var marked processTerminalError

	return errors.As(err, &marked)
}

// sessionRefusalCause names the local cause of a hub error that ends the
// session: the hub does not speak this node's protocol, or does not take the
// identities of its hello. No code ends the process.
func sessionRefusalCause(code pairing.ErrorCode) error {
	if code == pairing.ErrorUnsupportedProtocol {
		return werr.Wrapf(errorz.CeremonyUnsupportedProtocol, "%s", code)
	}

	return werr.Wrapf(errorz.CeremonyIdentityMismatch, "%s", code)
}
