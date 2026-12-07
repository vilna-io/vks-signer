# errorz

[![CI](https://github.com/gokern/errorz/actions/workflows/ci.yml/badge.svg)](https://github.com/gokern/errorz/actions/workflows/ci.yml)
[![Lint](https://github.com/gokern/errorz/actions/workflows/lint.yml/badge.svg)](https://github.com/gokern/errorz/actions/workflows/lint.yml)
[![CodeQL](https://github.com/gokern/errorz/actions/workflows/codeql.yml/badge.svg)](https://github.com/gokern/errorz/actions/workflows/codeql.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/gokern/errorz.svg)](https://pkg.go.dev/github.com/gokern/errorz)
[![Go Version](https://img.shields.io/github/go-mod/go-version/gokern/errorz)](go.mod)
[![License](https://img.shields.io/github/license/gokern/errorz)](LICENSE)

The core of a catalog of public errors. A public error is a package-level
sentinel with a stable machine code, a kind your transport maps to a status,
and a fixed detail text. At the boundary, `Resolve` finds the first public
error in a chain and tells you what to answer; anything else resolves to nil,
so a diagnostic cause never reaches a client by accident.

The package owns the shape and the lookup. Kinds, param keys and the
sentinels themselves stay in your application.

## Install

```sh
go get github.com/gokern/errorz
```

Requires Go 1.26+.

## Usage

Declare the vocabulary once:

```go
const (
    NotFound errorz.Kind = "NotFound"
    Conflict errorz.Kind = "Conflict"

    ParamID errorz.ParamKey = "id"
)

var (
    MemberNotFound = errorz.New("member.not_found", NotFound, "workspace member not found")
    MemberExists   = errorz.New("member.exists", Conflict, "member already exists")
)
```

Return a definition wrapped like any other error, with params when the client
needs to know which one:

```go
return werr.Wrap(MemberNotFound.WithParam(ParamID, id.String()))
```

Attach a diagnostic cause by joining it behind the definition:

```go
return werr.Wrap(errors.Join(MemberNotFound, cause))
```

Resolve at the transport boundary:

```go
if r := errorz.Resolve(err); r != nil {
    respond(statusOf(r.Kind), r.Code, r.Detail, r.Params)
    return
}
// not a public error: answer with a generic failure and log err
```

### Which error wins

`Resolve` visits the chain in the order of `errors.As`: the error itself, then
what it wraps, a joined error branch by branch, and returns the first public
error it meets. An error with params counts as its definition, so the result
depends on position only:

| Chain | Resolves to |
|---|---|
| `Join(A, B)` | A |
| `Join(A, B.WithParam(…))` | A |
| `Join(A.WithParam(…), B)` | A, with its params |
| `Join(foreign, B)` | B |

### Details worth knowing

- `Error()` of a definition, and of the error `WithParam` returns, is the
  detail text exactly as given. Add diagnostic context by wrapping at the call
  site.
- `Resolved.Params` is never nil and belongs to the caller; `WithParams`
  copies its argument.
- `Registry()` lists every definition created in the process, in creation order (package
  initialization order across packages), so a test can pin
  the vocabulary instead of mirroring it by hand. Nothing reads it unless you
  call it.
- Params are not bounded automatically. `errorz.Cut(value, limit)` shortens a
  value at a rune boundary and marks the cut; apply it where a param comes from
  input you do not control.

## Development

```sh
mise run check   # lint, tidy, race tests, govulncheck
```

## Links

- [API reference](https://pkg.go.dev/github.com/gokern/errorz)
- [werr](https://github.com/gokern/werr): the wrapper the examples use

## License

MIT, see [LICENSE](LICENSE).
