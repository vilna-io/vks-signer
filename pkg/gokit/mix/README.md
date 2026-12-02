# mix

Small, type-safe generic helpers. Every helper is a thin primitive over a
pattern that would otherwise be a hand-rolled loop or a three-line snippet
repeated across the codebase; helpers get removed when the standard library
catches up.

## Helpers

| Group | Functions |
|---|---|
| Slices | `SliceConvert`, `SliceConvertWithError`, `Unique`, `UniqueValues`, `HasDuplicates`, `SliceToMap` |
| Adapters | `ToString`, `ToAny`, `AsString`, `AsInt`, `AsInt64` — function values for the helpers above |

## Usage

```go
import "github.com/vilna-io/vks-signer/pkg/gokit/mix"

views := mix.SliceConvert(accounts, view.NewAccount)

states, err := mix.SliceConvertWithError(dto.States, vault.ParseState)
```

## What it deliberately does not wrap

Clamping (`min`/`max` builtins), pointer creation (`new(x)`), map key
deletion (`maps.DeleteFunc`), retry (owned per boundary). A conversion no
helper covers is an inline closure, not a new helper.
