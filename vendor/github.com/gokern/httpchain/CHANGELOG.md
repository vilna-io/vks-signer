# Changelog

Notable changes to `httpchain`. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Fixed

- `RequestLogger` records the method and path the request arrived with. A handler that rewrites the shared request or URL (a prefix-stripping router, say) no longer changes the access line.

### Changed

- `Recovery` passes the request to the reporter: `func(ctx, r *http.Request, err error)`. The error is the `*panics.Panic` itself; it no longer carries the method in its text.

### Added

- `KnownMethod`, which returns a standard HTTP method as it is and `_OTHER` for any other token, for metric labels, log fields and error reports.
- `WithLevel`, a `RequestLogger` option that chooses the level of each access line from its status. The default stays Info for every status.
- `Wrap` and the `Middleware` type.
- `TraceContext`, `IdentityHeaders` and `BodyLimit`.
- `RequestLogger` and the exported `ResponseRecorder` it is built on.
- `Admission` with the `http.server.active_requests` and
  `http.server.shed_requests` instruments.
- `Budget` and `ResponseWriteMargin`.
- `Recovery`, answering through an `http.Handler`, and `AbortConnection`.
- `ErrInvalidConfig`, wrapped by every constructor that rejects its input.
