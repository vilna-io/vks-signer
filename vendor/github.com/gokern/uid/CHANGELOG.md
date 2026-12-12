# Changelog

Notable changes to `uid`. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.1.0 — 2026-12-12

Initial release.

### Added

- `UUID[T]`, a typed UUID over `github.com/google/uuid`.
- `New` (v7), `NewRandom` (v4), `FromName` (v5), `From`, `Parse`,
  `ParseCanonical` and `ErrInvalid`.
- `String`, `UUID`, `IsZero`, `Compare`, text, and `database/sql` codecs.
- `ErrInvalid` is returned as it is, never wrapped, and never contains the
  rejected input.
