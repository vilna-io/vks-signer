package secret

import (
	"errors"
	"net/url"
)

// parseOp is the operation [url.Parse] reports in its [url.Error].
const parseOp = "parse"

var errInvalidURL = errors.New("invalid URL")

// unparseable is what [Endpoint] returns for a value net/url refuses.
const unparseable = "<unparseable endpoint>"

// Endpoint renders a URL as scheme and host only, for error messages and logs.
// The path, query, fragment and userinfo are dropped: endpoint URLs carry
// tokens in the path or the query and passwords in the userinfo. A value
// net/url refuses to parse yields "<unparseable endpoint>" instead of the raw
// string, which could still hold the credential.
func Endpoint(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return unparseable
	}

	return u.Scheme + "://" + u.Host
}

// StripURLError removes the URL from a *[url.Error] anywhere in err's chain.
// The cause of a URL parse failure, which can quote a fragment of the input
// such as an invalid port, is replaced by "invalid URL".
// The text net/http returns for a failed request repeats the full request URL,
// credentials included. The result renders as the operation and the cause,
// for example "Get: dial tcp: lookup api.example: no such host", and unwraps
// to the cause, so errors.Is and errors.As still find context.DeadlineExceeded,
// *net.OpError, *net.DNSError, TLS errors and the like.
//
// An error that holds no *[url.Error] is returned as it is, and nil stays nil.
// When one is found the result replaces err entirely, so any wrapping around
// the *[url.Error] is dropped: call StripURLError where the request error is
// received, before adding context.
func StripURLError(err error) error {
	urlErr, ok := errors.AsType[*url.Error](err)
	if !ok {
		return err
	}

	if urlErr.Op == parseOp {
		return &strippedError{op: parseOp, err: errInvalidURL}
	}

	return &strippedError{op: urlErr.Op, err: StripURLError(urlErr.Err)}
}

// strippedError is a [url.Error] without the URL.
type strippedError struct {
	err error
	op  string
}

func (e *strippedError) Error() string {
	return e.op + ": " + e.err.Error()
}

func (e *strippedError) Unwrap() error { return e.err }

// Timeout reports whether the cause is a timeout, as [url.Error.Timeout] does.
func (e *strippedError) Timeout() bool {
	t, ok := e.err.(interface{ Timeout() bool })

	return ok && t.Timeout()
}
