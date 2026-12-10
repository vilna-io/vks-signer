# `httpchain`: the canonical net/http middleware chain

[![CI](https://github.com/gokern/httpchain/actions/workflows/ci.yml/badge.svg)](https://github.com/gokern/httpchain/actions/workflows/ci.yml)
[![Lint](https://github.com/gokern/httpchain/actions/workflows/lint.yml/badge.svg)](https://github.com/gokern/httpchain/actions/workflows/lint.yml)
[![CodeQL](https://github.com/gokern/httpchain/actions/workflows/codeql.yml/badge.svg)](https://github.com/gokern/httpchain/actions/workflows/codeql.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/gokern/httpchain.svg)](https://pkg.go.dev/github.com/gokern/httpchain)
[![Go Version](https://img.shields.io/github/go-mod/go-version/gokern/httpchain)](go.mod)
[![License](https://img.shields.io/github/license/gokern/httpchain)](LICENSE)

The middleware every `net/http` service ends up writing and no two copies agree
on: trace context, hygiene headers and a body cap, an access log, admission, a
request budget and a panic barrier. Each one is a plain
`func(http.Handler) http.Handler`, so the chain composes with any router.

The package carries what is generic. Problem bodies, CORS, authentication,
idempotency, reverse proxying and server construction stay with the service:
what a refusal or a panic looks like to a client is injected as a handler.

## Install

```sh
go get github.com/gokern/httpchain
```

Requires Go 1.26+. The dependencies are `net/http`, the OpenTelemetry API,
`zerolog` and [`gokern/panics`](https://github.com/gokern/panics).

## Quick start

```go
limit, err := httpchain.BodyLimit(1 << 20)
// handle err; every constructor that can be misconfigured returns one

admission, err := httpchain.Admission(128, meter, refuse)
budget, err := httpchain.Budget(10 * time.Second)
recovery, err := httpchain.Recovery(report, respond) // respond is an http.Handler

handler := httpchain.Wrap(mux,
    httpchain.TraceContext,
    httpchain.IdentityHeaders("Shop", map[string]string{"Version": version}),
    limit,
    httpchain.RequestLogger(logger),
    admission,
    budget,
    recovery,
)
```

`Wrap` applies the middleware in order: the first argument is outermost.

## Usage

The order above is the intended one, outermost first:

1. **`TraceContext`** extracts the inbound trace (whatever the process-wide
   propagator reads) into the request context, so everything after it, the
   access log included, sees it.
2. **`IdentityHeaders(prefix, headers)`** sets response headers under a
   prefix: prefix `Shop` and key `Version` give `Shop-Version`. A key that
   already carries the prefix is used as written.
   **`BodyLimit(n)`** caps request bodies with `http.MaxBytesHandler`; whoever
   reads the body meets the error and the service decides the answer.
3. **`RequestLogger(logger, opts...)`** writes one access line per request after the
   chain below has returned: method, path, first final status, bytes written
   and duration (the method through `KnownMethod`), at Warn for a 5xx and Info
   otherwise unless `WithLevel` chooses the level from the status. Events carry the request context
   (`zerolog.Event.Ctx`), so a hook on the logger can add trace identifiers.
   The field names are not stable before v1. The writer wrapper it uses is
   exported as `ResponseRecorder` for tests and for your own middleware.
4. **`Admission(limit, meter, refuse)`** works on at most `limit` requests at
   once and hands the rest to `refuse` immediately, never queueing. It records
   `http.server.active_requests` and `http.server.shed_requests` on the meter.
   A limit below one or a nil meter or handler is `ErrInvalidConfig`.
5. **`Budget(d)`** gives each request a context deadline. It never extends a
   deadline the request already had. Size `http.Server.WriteTimeout` as the
   longest budget plus `ResponseWriteMargin`, so a handler stopped by its
   budget can still publish its answer.
6. **`Recovery(report, respond)`** is the panic barrier. A panic is reported
   once as an error carrying the value and the stack (read it with
   `panics.As`; the reporter also gets the request) and answered by the
   `respond` handler, which gets the request too. If the response is already
   committed, the connection is aborted instead of writing a second body;
   `http.HandlerFunc(httpchain.AbortConnection)` is a `respond` that always
   aborts. `http.ErrAbortHandler`
   passes through unreported.

Outside the chain, **`TypeOnlyErrors(provider)`** wraps a tracer provider so
the spans of a generated server record an error's type and never its text: the
text of a decode failure quotes what the client sent. Pass the wrapped provider
to the server in place of the bare one.

Runnable versions of each piece are in the package examples on
[pkg.go.dev](https://pkg.go.dev/github.com/gokern/httpchain).

## Development

The tools are pinned in `mise.toml`.

```sh
mise run test    # race detector, shuffled, coverage profile
mise run lint    # golangci-lint
mise run check   # everything CI runs: lint, tidy, test, vulnerability scan
```

## Links

- [API reference](https://pkg.go.dev/github.com/gokern/httpchain)
- [Changelog](CHANGELOG.md)
- [`panics`](https://github.com/gokern/panics), the recovered-panic type the barrier reports

## License

MIT, see [LICENSE](LICENSE).
