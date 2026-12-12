# Changelog

Notable changes to `secret`. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.1.0 — 2026-12-12

Initial release.

### Added

- `Value`, a string that redacts under `fmt`, `encoding/json`,
  `encoding.TextMarshaler` and `log/slog`, with an explicit `Reveal`.
- `Endpoint`, which renders a URL as scheme and host.
- `StripURLError`, which removes the URL from a `*url.Error` and keeps its
  operation and cause.
