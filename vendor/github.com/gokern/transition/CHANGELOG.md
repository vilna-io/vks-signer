# Changelog

Notable changes to `transition`. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.1.0 — 2026-12-12

Initial release.

### Added

- `Table`, an immutable state transition table built by `New` with terminal
  states, self-edges and construction-time validation, and its `Allows`,
  `Next`, `Terminal` and `Check`.
- `Error` and `ErrForbidden`: the refusal of one move, carrying both states
  and matching `ErrForbidden` under `errors.Is`.
