# Changelog

Notable changes to `errorz`. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.1.0 — 2026-12-12

Initial release.

### Added

- `Error`, `New`: a public error definition (code, kind, detail), recorded in a
  registry on creation.
- `Error.WithParam`, `Error.WithParams`: runtime params that keep the
  definition visible to `errors.Is` and `errors.As`; the map is copied.
- `Resolve`: the first public error of a chain in `errors.As` order, as a
  `Resolved` with a never-nil, caller-owned `Params`.
- `Registry`: every definition created in the process, in creation order, as a copy.
- `Cut`, `CutMarker`: rune-safe bound for param values, applied only when
  called.
