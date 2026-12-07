// Package secret keeps credentials out of logs, error messages and encoded
// output.
//
// [Value] is a string that prints as [REDACTED] however it is formatted,
// logged or marshalled; the only way to read it is the explicit [Value.Reveal].
// Secrecy is a property of the type, so it holds wherever the value travels.
//
// [Endpoint] and [StripURLError] cover the other case: a secret that sits
// inside a URL, such as a token in the path or a password in the userinfo.
// [Endpoint] renders a URL as scheme and host for diagnostics.
// [StripURLError] removes the URL from the error that net/http returns, whose
// text otherwise repeats the full request URL, while keeping the cause that
// makes the failure diagnosable: DNS, connection refused, TLS.
//
// Neither cleans up after the fact. Apply them where the value or error is
// created, before anything wraps or logs it.
package secret
