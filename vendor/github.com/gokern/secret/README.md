# `secret`: keep credentials out of logs and errors

[![CI](https://github.com/gokern/secret/actions/workflows/ci.yml/badge.svg)](https://github.com/gokern/secret/actions/workflows/ci.yml)
[![Lint](https://github.com/gokern/secret/actions/workflows/lint.yml/badge.svg)](https://github.com/gokern/secret/actions/workflows/lint.yml)
[![CodeQL](https://github.com/gokern/secret/actions/workflows/codeql.yml/badge.svg)](https://github.com/gokern/secret/actions/workflows/codeql.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/gokern/secret.svg)](https://pkg.go.dev/github.com/gokern/secret)
[![License](https://img.shields.io/github/license/gokern/secret)](LICENSE)

Secrets leak through the paths nobody reviews: a config struct printed with
`%+v`, a `slog` call that logs the whole request, an `http.Client` error that
repeats the URL with its token. `secret` closes those paths at the source:

- `secret.Value` is a string that prints as `[REDACTED]` everywhere.
- `secret.Endpoint` renders a URL as scheme and host.
- `secret.StripURLError` removes the URL from a failed request's error and
  keeps the cause.

## Quick start

```sh
go get github.com/gokern/secret
```

Requires Go 1.26+.

```go
type Config struct {
    Host   string
    APIKey secret.Value
}

cfg := Config{Host: "api.example.com", APIKey: "k-12345"}

fmt.Printf("%+v\n", cfg)          // {Host:api.example.com APIKey:[REDACTED]}
slog.Info("starting", "cfg", cfg) // APIKey is [REDACTED] in every handler

req.Header.Set("Authorization", "Bearer "+cfg.APIKey.Reveal())
```

## Usage

### Value

`Value` is `type Value string`, so it works as a field set from the environment
or decoded from JSON. Under every `fmt` verb, as a struct field, in
`encoding/json`, in any `encoding.TextMarshaler` encoder and through
`slog.LogValuer` it shows `[REDACTED]`. `Reveal` (or an explicit `string(v)`)
is the only way out, so searching for it lists every place a secret is read.

Limits that come from the standard library, not from this package:

- `fmt` cannot call a method on an unexported struct field; keep a `Value` in an
  exported one.
- `fmt` handles `%p` before it consults any method, and prints the raw value
  for `%w` outside `fmt.Errorf`'s error operands; `go vet` rejects both for a
  string.
- `encoding/json` writes the keys of a string-kinded map directly; do not key a
  map by `Value`.
- A `Value` handed to a database driver or an encoder as data would be written
  as `[REDACTED]`. `Reveal` it at the call.

### Endpoint

```go
secret.Endpoint("postgres://user:pass@db.example.com:5432/app?sslmode=disable")
// "postgres://db.example.com:5432"
```

Path, query, fragment and userinfo are dropped. A value `net/url` refuses to
parse becomes `<unparseable endpoint>`, never the raw string.

### StripURLError

```go
resp, err := client.Do(req)
if err != nil {
    return fmt.Errorf("call upstream: %w", secret.StripURLError(err))
}
```

The text of a `*url.Error` repeats the full request URL. `StripURLError` keeps
the operation and the cause and drops the URL, so a refused connection, a DNS
failure or a TLS error stays diagnosable and `errors.Is` and `errors.As` still
find `context.DeadlineExceeded`, `*net.OpError` and `*net.DNSError`. It
replaces the error it finds, so call it where the request error is received,
before adding context.

## Development

```sh
mise install     # pins golangci-lint and govulncheck
mise run check   # lint, tidy, race tests, govulncheck
```

## Links

- [API reference](https://pkg.go.dev/github.com/gokern/secret)
- [Changelog](CHANGELOG.md)

## License

MIT, see [LICENSE](LICENSE).
