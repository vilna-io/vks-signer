# `transition`: state machine tables with one refusal error

[![CI](https://github.com/gokern/transition/actions/workflows/ci.yml/badge.svg)](https://github.com/gokern/transition/actions/workflows/ci.yml)
[![Lint](https://github.com/gokern/transition/actions/workflows/lint.yml/badge.svg)](https://github.com/gokern/transition/actions/workflows/lint.yml)
[![CodeQL](https://github.com/gokern/transition/actions/workflows/codeql.yml/badge.svg)](https://github.com/gokern/transition/actions/workflows/codeql.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/gokern/transition.svg)](https://pkg.go.dev/github.com/gokern/transition)
[![License](https://img.shields.io/github/license/gokern/transition)](LICENSE)

An entity with a status needs one place that lists which moves are legal, and
one error that says a move was not. `transition` is that table: each state maps
to the states it may move to, terminal states have none, and a self-edge is a
state that lists itself.

## Quick start

```sh
go get github.com/gokern/transition
```

Requires Go 1.26+.

```go
type Status string

const (
    Pending Status = "pending"
    Active  Status = "active"
    Closed  Status = "closed"
)

var statuses = transition.New(map[Status][]Status{
    Pending: {Active, Closed},
    Active:  {Closed},
    Closed:  nil, // terminal
})

func (a *Account) Close() error {
    if err := statuses.Check(a.Status, Closed); err != nil {
        return err
    }

    a.Status = Closed

    return nil
}
```

## Usage

- `New` copies the map and panics on a malformed table: a target that is not
  declared as a key, or a target listed twice. The table is static data, so
  this fails at package initialisation.
- `Allows(from, to)`, `Next(from)` and `Terminal(state)` query the table. An
  undeclared state allows nothing and is terminal.
- `Check(from, to)` returns nil or an `*transition.Error[S]` with `From` and
  `To`. Every such error matches `transition.ErrForbidden`:

```go
err := statuses.Check(Closed, Active)
errors.Is(err, transition.ErrForbidden) // true

var forbidden *transition.Error[Status]
errors.As(err, &forbidden) // forbidden.From == Closed, forbidden.To == Active
```

To give the refusal a meaning in your own error vocabulary, join it with your
sentinel; the states stay in the message and `errors.Is` matches both:

```go
return errors.Join(ErrAccountNotActive, err)
```

The table decides legality from the two states only. A guard that needs more
stays in the command, next to the `Check` call.

## Development

```sh
mise run check   # lint, tidy, tests with the race detector, govulncheck
```

## Links

- [Go reference](https://pkg.go.dev/github.com/gokern/transition)
- [Changelog](CHANGELOG.md)

## License

MIT, see [LICENSE](LICENSE).
