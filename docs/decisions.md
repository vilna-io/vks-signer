# Decision log

Decisions this repository made for itself, newest first. An entry is added when
a choice is made and is never rewritten afterwards: a decision that stops
holding gets a new entry, and the old one keeps its number with its status
changed to name the entry that replaced it.

This log starts on 2026-12-06, so the entries below were written down on one
day; each records a decision the code already embodied. Everything after them
is dated when it was decided.

## 16. A down migration refuses or says why it is safe, and every migration bounds its locks

**Date:** 2026-12-16 · **Status:** accepted

**Context.** A data-losing down carried an `Irreversible data loss:` comment banner and either refused on populated data or, marked `lint:lossy-down`, did not. The banner repeated what the refusal's own message says, and the one unrefused down here (`000017`) does not lose anything the service needs: it returns completed participation to signing, a supported path a test pins. Migrations also did not bound how long they wait for a lock, so an `ALTER TABLE` could queue behind a long transaction and every later query on the table behind it.

**Decision.**
- A down is safe to run or it refuses. Safe is the inverse of its own up, or a statement over data that is rebuilt or restored, marked `-- lint:safe-down <reason>`. Refusing is a `DO` block that raises while the data exists. The banner is gone; `000017` carries `lint:safe-down`.
- Every migration file, up and down, opens with `SET LOCAL lock_timeout = '5s'` and `SET LOCAL statement_timeout = '60s'`; a concurrent index build and a `DO` block that commits its own batches are the exceptions. Applied files take the preamble in place: the migration tool records the version number and never the text, and the preamble changes no object.
- `mise run lint:persistence` enforces both. This replaces the down-migration convention of the persistence-layer decision; its other conventions stand.

**Consequences.** No schema object changes. A migration that cannot take its lock within five seconds fails and is retried instead of stalling the table.

## 15. A request the caller abandoned is answered 499

**Date:** 2026-12-13 · **Status:** accepted

**Context.** The signer answered a caller that disconnected with `503 request.canceled`. A 503 says the service failed, and a disconnect is not a failure. The status is also what a retry policy reads.

**Decision.** The answer is `499` with the title `Client Closed Request`; the `code` keeps its spelling, and the answer is still not reported. A request whose own time budget expired stays `503 request.timeout`, and a request refused at the in-flight limit stays `503` with `Retry-After: 1`.

**Consequences.** The caller that left never reads the answer, so no client sees the change; a log filter or proxy rule that matched the old 503 for cancellation must match 499. The contract declares neither status, as for the other transport answers.

## 14. The access line is Warn for a 5xx and carries a constant message

**Date:** 2026-12-13 · **Status:** accepted

**Context.** Entries 8 and 11 kept a 5xx access line at error level for an alert that matched it. That alert (Uptrace monitor 13907) reads error-level log groups, an unclassified failure is already reported once where it is answered, and the access line had no message, so a log pipeline grouped it by its whole attribute dump and each 5xx opened a group of its own.

**Decision.** `httpchain.RequestLogger` runs with its default policy: Warn from 500 up, Info otherwise, with the constant message `request completed`. The signer's own `AccessLevel` is removed.

**Consequences.** Every error event is a report; a 5xx is still found at Warn with its `status`, `path` and `duration`. Entries 8 and 11 are superseded on this point only.

## 13. A finished run keeps offering its envelopes, the funnel takes the signal apart from failures, and the image builds on Debian 13

**Date:** 2026-12-12 · **Status:** accepted

**Context.** The last envelope of a ceremony could be lost. When the session's outbound queue
was full or a reconnect was under way, the offer of a freshly sealed envelope was refused; if
the native run then ended, `Quiesce` stopped further offers and `Release` dropped the attempt
from the retry rotation, so the envelope was never offered again and the other participants
waited for the whole lease. The exit funnel told a stop from a failure by walking the task
group's joined error for a signal, and the builder stage ran on an older Debian than the
runtime.

**Decision.**
- An attempt whose run has finished stays in the relay's retry rotation after `Release` for as
  long as the Hub has not confirmed all of its envelopes and its lease term has not ended. It
  accepts nothing and answers nothing; the registry slot is freed as before. It leaves when
  the last `RelayStored` arrives, when the term ends, when the attempt is aborted, or when
  the process stops.
- `bootstrap.RunTasks` runs the group with `RunWithSignal` and logs the stop once
  (`process stop requested`, with a `signal` or `cause` field). The result holds failures
  only, and the funnel exits non-zero exactly when it is not nil. A SIGTERM test runs the
  built API binary: exit 0 on the signal, exit 1 when a cleanup armed through the
  `qualification` build tag fails. `mise run test:qualification` runs it, and the ordinary
  suite leaves `internal/qualification_test` out.
- The `Dockerfile` and `.dockerignore` sit at the repository root; the native recipes stay in
  `build/`. Every Go stage is `golang:<version>-trixie`, the runtime stays
  `distroless/cc-debian13`, and the `qualification` stage runs on both architectures.

This replaces the native-image decision's Debian 12 builder and `build/Dockerfile`
location, and the exit funnel of the relay-retry decision, which now runs the group with
`taskgroup.RunWithSignal`.

**Consequences.** Retransmission after the run costs at most the same bounded passes as before
and holds ciphertext already sealed, nothing new in memory. No wire, schema or stored byte
changes.

## 12. The image is native: how it differs from a pure-Go image

**Date:** 2026-12-10 · **Status:** accepted

**Context.** The worker links a C++ library through cgo, so its image cannot be a static
build on a static base. The other parts of the image (user, labels, health check,
migrations, layout) follow the same rules as any Go service image and are checked by
`lint:docker` and `docker:prove`.

**Decision.** The native image differs in exactly these ways, each with its safeguard:
- The runtime is `gcr.io/distroless/cc-debian13:nonroot`, and the builder's libc is never
  newer than the runtime's. The builder is still Debian 12 (`golang:<version>-bookworm`);
  moving it to Debian 13 changes the bytes of the custody crypto library and waits for the
  `qualification` stage to pass on both architectures. If it fails there, the builder stays
  on Debian 12 until its security support ends.
- Network inputs are verified before use: the CMake archive against `mise.lock` and a
  SHA-256 in the Dockerfile (the build fails on drift), the OpenSSL archive against
  `OPENSSL_SHA256`, the `cb-mpc` source by commit. `apt` packages exist in build stages
  only, are not pinned, and nothing from `apt` reaches the runtime image.
- Native stages are built on the target architecture (no `--platform=$BUILDPLATFORM`), and a
  `qualification` stage runs the native tests there. It is not the default target, and no
  other test stage exists.
- The legal texts of every linked component are copied to `/usr/share/licenses/vks-signer/`
  by `build/collect-notices.sh`; `docker:smoke` asserts them.
- `mise.lock` is read inside the build for the CMake pin, so `.dockerignore` must not exclude
  it. `GOFLAGS=-tags=gofuzz` mirrors the host build to avoid duplicate native secp256k1
  symbols.
- The image keeps `ENTRYPOINT ["/app/signer"]` although it holds two binaries: the published
  `deploy/compose.yaml` starts the worker through the default, and the line above the
  instruction says so (`# published default: deploy/compose.yaml`; `lint:docker` requires the
  file to exist). The migrator and the API name their entrypoints.
- The migration tool's module cache is cleaned at the end of the step that collects its
  licence texts, which read from it.

**Consequences.** The native build is slow, so `docker:check` is a task to run before
changing the Dockerfile, not part of `check`. `build/Dockerfile` and
`build/Dockerfile.dockerignore` sit under `build/` beside the native recipes they consume.

## 11. One report seam, a type-only tracer, and log texts that are fixed literals

**Date:** 2026-12-10 · **Status:** accepted

**Context.** Errors reached the tracker through three paths (the exit funnel's bridge and two
direct captures in the HTTP transport), the panic report carried the panic's value as its
message, the Sentry client dropped request and user data in a hook that also served as a
scrubber, probe-server lines were plain text beside the JSON lines, and the process had no
tracer, so the decode error ogen puts on a span (it quotes a byte of the refused value) had
nowhere to go yet.

**Decision.**
- `internal/report` is the one place an error that ends where it is handled is written down
  and handed on: `report.Error(ctx, err, msg)` logs at error level, then forwards the
  original value to the reporter `bootstrap` registers. The reporter tags the report with
  `trace_id` and `span_id` when the context carries a valid span and attaches the call site's
  text as context. Only `bootstrap` imports `sentry-go`. The process stays off any shared
  logging module, so the seam and its two log hooks (trace ids, context fields) live here.
- A recovered panic is reported as `panics.Describe`: the panic's type and frames, never its
  value, which is whatever the panicking code passed. The HTTP barrier, the exit funnel and
  the supervisor's fatal line all use it, and the HTTP text is `HTTP handler panicked`.
- The client options are one function with a test that names every field set and requires
  the rest to be zero. The one `BeforeSend` clears the host name of an operator-run binary
  and edits no error value. `SENTRY_SAMPLE_RATE` (default 1, 0 disables) is read like the other
  services', and an empty DSN is a warning that names the environment. The client's own
  diagnostics stay on, forwarded as one fixed warning: it is the only signal of a failed
  delivery from a binary the operator runs.
- Both processes build a tracer provider and the W3C propagator at startup. Nothing is
  exported until `OTEL_TRACES_ENDPOINT` names a collector; the boot line says which it is.
  The generated server receives its provider through `httpchain.TypeOnlyErrors`, so a span
  records an error's type and a fixed withheld text, never the decoder's message. The SDK's
  own diagnostics are written as one fixed warning with the SDK's constant text as a field.
  Shutdown of the tracer and the meter provider is a warning and is not joined into the
  process's result.
- Log messages are fixed literals (`mise run lint:log-text`, and `Msgf` is refused by the
  linter); listener lines name the listener in a `server` field, and the probe server logs
  through the process logger instead of printing its own lines.

**Consequences.** No wire, schema or stored byte changes. An error report now carries the
panic's type where it carried its value, and loses the request method it used to attach (the
method is on the log line). A 5xx access line stays at error level. The empty-DSN line is a
warning where it was informational.

## 10. Started follows the graph, the watchdog arms after started, and a signal during the boot fails the boot

**Date:** 2026-12-09 · **Status:** accepted

**Context.** Both processes announced started before they built their dependency graph, and the
signer armed its watchdog before it even bound the probe listener. A refusal in the graph then
landed after started, inside the liveness probe's short tolerance instead of the startup
probe's budget, and a slow database or reconciliation spent the supervisor loop's silence
window before the loop existed. A signal that arrived before the process installed a handler
killed it on Go's default action, with no report and none of the deferred cleanup.

**Decision.** The graph is built first, then the signal context is checked, then started is
announced; the signer's watchdog arms right after started, before readiness. The signal
context is derived at the top of `Run`, so a signal during the boot fails the boot as an
ordinary reported error and the deferred cleanup runs. The API's meter provider is built after
the logger so its failure is logged. The loader is the shared `load.go`: the error-reporting
DSN is a `secret.Value`, cross-field relations are struct-level rules worded with the
variable names, and `Validate()` carries the origin checks. The pool and drain warnings are
`checks.go` over plain values, and the adapters that translate the responder ports now live
beside the signer's composition root.

**Consequences.** Environment variable names and defaults are unchanged. Validation failures
read `<VARIABLE> must be <rule>, got <value>` and never show a secret. `/livez` turns true at
the arm instead of at started. The order tests hold the graph build and read the probes while
it runs.

## 9. A worker's loop lives in transport, and the relay retry is a strand of the session group

**Date:** 2026-12-09 · **Status:** accepted

**Context.** The relay's retransmission loop was a bare goroutine started by `Relay.Attach` in
the worker layer. A panic there bypassed the session group that contains a panic in every
other session strand, so the process died where it stood, without the shutdown sequence that
quarantines pending key material and ends the live attempts first. The same layer held the
timer, so the unit could not be tested without a clock.

**Decision.**
- The worker layer holds units and no clock: `internal/workers` starts no goroutine and uses
  no timer, ticker or `time.After`, and `mise run lint:workers` refuses all of them. A worker
  package comment carries a `Poison:` paragraph, and the transport package that runs a worker
  carries `Loop kind:` and `Scaling:` paragraphs.
- `Relay.Attach` publishes the session, offers the first bounded pass and returns an
  `Attachment`; it starts nothing. The transport's retry strand waits until the next pass is
  due, calls `Retry`, and is a task of the session's own group, so a panic in a pass ends the
  group through its result like a panic in any other strand. The cadence stays in the relay and
  survives a reconnect; a withdrawn attachment waits a whole interval and offers nothing.
- The session keeps its own task group, now documented as deliberate: its lifetime is a
  reconnect, not the process. The supervisor keeps its single liveness track, because a
  wedged strand cannot be restarted away without destroying the native computations of every
  live attempt.
- The hand-written signal walker in the exit funnel is replaced by `taskgroup.RunWithSignal`, which
  returns the signal that stopped the run beside the run's failures.
- `.golangci.yaml` gains a `workers-purity` rule: no `pgx` and no `database/sql` in
  `internal/workers` outside `providers.go` and `wire.go`.

**Consequences.** No wire, schema or stored byte changes, and the retransmission cadence
(500 ms, eight offers per pass) is the one that shipped.

## 8. One HTTP chain, handlers that decode, call once and encode, and use cases that classify their own refusals

**Date:** 2026-12-09 · **Status:** accepted

**Context.** The API's middleware was hand-written in this repository: a body cap, an access
logger, admission, a request budget and a panic barrier, none of them shared with the other
services. A handler composed several application calls, built application DTOs and wire
responses inline, and mapped domain sentinels to public codes itself. An unclassified error
was answered as an internal error and never reported. Updating the settings wrote the name
and the ceiling in two units, so a failed second write left the first stored.

**Decision.**
- The chain is built with `github.com/gokern/httpchain`. CORS and `Cache-Control: no-store`
  keep the slot they had, outside the logger and admission, so a preflight is still never
  logged or shed. A 5xx access line stays at error level.
- A handler is one decode, one application call and one encode. DTOs are built in `decode`
  and wire responses in `encode`; `mise run lint:handlers` (a Go program shared with the
  other services) refuses a second application call in a handler and a literal of an
  application DTO or a generated wire type there, and keeps one `TestHandler_` test per
  contract operation.
- The status is assembled by one application service, `statusservice`, which also owns the
  clock reading; the relationship with the paired coordinator is one `pairingservice.Hub` read; naming the signer
  before pairing is a rule of `pairingservice`, answered `signer.name_required` as before.
- Updating the settings is one application call in one unit: both fields are validated, the
  name is written, then the ceiling, and the stored row is read back. The response bytes of
  every failing path are the ones the two-write form answered, so the change ships; only the
  stored state differs, and a refused update now leaves nothing behind.
- The authentication use cases classify their refusals at the use-case boundary
  (`authservice`): the domain sentinel stays in the chain behind its public error. A state
  conflict is `user.state_invalid` for resetting or deleting another user and
  `auth.state_conflict` everywhere else. The transaction decision does the same for its
  five outcomes. Handlers keep only which response type the contract gives each public error.
- The pairing refusals stay in the handler: their status depends on the operation (a refused
  token is 400 when beginning and 422 when confirming), which a table shared by all routes
  cannot say.
- The owner activation announcement is a port of `authservice`, called after the commit.

**Consequences.** No status, header or problem body changes. The access line names its fields
`duration` and `bytes` (it was `duration_ms` and `response_bytes`) and no longer carries the
message `request handled`. An error nothing classified is
reported once where it is answered.

## 7. The persistence layer reports facts, owns one handle and keeps domain values out of defaults

**Date:** 2026-12-07 · **Status:** accepted

**Context.** Repositories reached the database through a type that fell back to the pool when
no unit was open, so a lock or a multi-statement write could run outside one without anyone
noticing. They also chose client-visible error codes at the insert, converted rows to
domain values in several places, and several columns carried a default for a value the
domain owns.

**Decision.**
- A repository holds one `Handle`. A method that locks or writes more than one statement
  takes the unit's client with `TxClient`, which panics when none is open: calling it
  outside `Manager.Do` is a programming error, not a runtime condition. A single-statement
  read may fall back to the pool with `Client`.
- `Manager.DoConsistentRead` refuses to start inside an open unit (`ErrNotOutermost`)
  instead of silently joining a read-write unit and losing its snapshot.
- An insert reports whether it inserted. The service reads the stored row back and picks the
  client-visible code; the adapter builds an error code only for storage and backend
  failures.
- Rows become domain values in `decode/` and the root package's decoders, and back only in
  `encode/`; `pgconv` builds only the `pgx` carriers.
  A repository's own `Get` answers `(value, found, error)`.
- A column the domain owns has no `DEFAULT`. Migration `000022` drops the defaults of
  `accounts.key_epoch`, `audit_events.actor_kind`, `auth_settings.totp_policy` and
  `auth_settings.policy_version`, because every statement that inserts into those tables
  names the column. The defaults of `settings.hub_name`, `hub_name_status` and
  `max_accounts` stay: the API role's `INSERT` privilege names only its own columns, so the
  schema supplies the rest. The same migration gives the table-level `CHECK`s of the local
  authentication tables names that say what they hold.
- The `000017` down returns `participation_completed` transactions to `signing` and keeps every
  other row. It carries the data-loss banner but does not refuse on populated data: the
  downgrade is meant to run with rows present, and the populated-downgrade test pins that on
  purpose. It is the one down that destroys data without refusing.
- `mise run lint:persistence` enforces these conventions, and a down migration that destroys
  data says so in a banner.

**Consequences.** Stored data and client-visible behaviour do not change. A repository
method used outside a unit fails at the first call in a test, not in production.

## 6. The application layer is split by audience and answers lookups with a found flag

**Date:** 2026-12-07 · **Status:** accepted

**Context.** The account, audit, vault and transaction services served two callers with
different rights: an operator acting through the manager, and the signer process acting on
its own. One type carried both, so the authorizer and the human-attributing auditor were
optional, and the automatic path ran with them unset behind type assertions and nil
branches. The auth service's repository was one wide port. Lookups reported a miss as a nil
result, which the `nilnil` linter had to be silenced for. Worker packages imported the
application services' request and result types.

**Decision.**
- Each service type serves one audience. The manager-facing type requires its authorizer and
  its auditor; the signer process calls types of its own (account lifecycle, audit chain,
  vault and transaction announcements). There is no mode in which a check is skipped.
- The auth service's repository is four ports: settings, users, sessions and TOTP factors.
  A method that needs several rows to be consistent (the session sweep) stays on the port
  that owns the rows it deletes.
- A lookup answers `(value, found, error)`; an absent row is `found == false` and callers
  branch on the flag, never on nil. An operation that can settle or stay pending returns a
  typed outcome instead of a nil result. The `nilnil` suppressions are removed.
- A constructor with more than six dependencies takes a `Params` struct, and only the
  application layer is exempt from the six-argument limit.
- Workers own their announcement request and result types. Plain-field adapters in
  `internal/bootstrap` translate them to the application services, so the workers package
  does not import the application layer.
- The transaction manager rolls a unit back when its callback panics and when its request is
  cancelled, and reports a unit that ended with its request as a storage failure.

**Consequences.** Client-visible behaviour does not change. A new service states its
audience in its type, and a new lookup returns a found flag.

## 5. Domain packages declare a kind, and a refused transition keeps its table error

**Date:** 2026-12-07 · **Status:** accepted

**Context.** The domain packages mix entities, stored values and read models, and the
rules that fit one do not fit another. Package comments described the errors, but not
what kind of package they belonged to, and two packages (`rpcsource`,
`transactioncontext`) had no package comment. A refused state edge came back as the
transition table's own error in some packages and joined with a sentinel in others.

**Decision.** Each domain package comment carries one line, `Kind: <kind>.`, with one of
`entity`, `value object`, `fact`, `composition package` or `leaf`: `account`, `auth`,
`transaction` and `vault` are entities; `artifact`, `rpcsource`, `settings` and `signer` are
value objects; `audit`, `pairing` and `transactioncontext` are facts; `mpc` composes the
others; `ids` and `secret` are leaves. A refusal of a state edge that no client can reach
(`account`, `transaction`, `vault`) stays a wrapped `*transition.Error` (class 2), matched by
`errors.Is(err, transition.ErrForbidden)`, and gets no package sentinel. The domain's
import allow-list names the `vks-core` subpackages it uses, not the whole module.

**Consequences.** Client-visible behaviour does not change. A new domain package states its
kind in the same commit that adds it.

## 4. Tests start their own PostgreSQL

**Date:** 2026-12-06 · **Status:** accepted

**Context.** Database-backed tests used to need an administrator connection to
a server somebody had started, named by `VKS_TEST_POSTGRES_ADMIN_URL`, and a
second variable decided whether its absence skipped or failed them. A fresh
clone could not run `mise run test` without hidden setup, and a local run could
point the suite at a database that held something else.

**Decision.** Each test binary that needs PostgreSQL starts one container
(`internal/testutil/pgservertest`) on first use and removes it when the binary
ends. Tests create one throwaway database per test inside it. No address
reaches a test through the environment, and a package that needs a database and
cannot start one fails instead of skipping.

**Consequences.** `mise run test` needs a Docker engine and nothing else;
`mise run check` needs none. Each package pays one container start.

## 3. The worker links one native secp256k1

**Date:** 2026-12-06 · **Status:** accepted

**Context.** go-ethereum binds its own copy of libsecp256k1 through cgo, and
cb-mpc links a second one. Two of them do not link into one binary.

**Decision.** Every Go invocation builds with `-tags=gofuzz`, which switches
go-ethereum onto its pure-Go implementation. The tag is pinned in `mise.toml`
and in the Dockerfile, and a test asserts that the signer binary's import graph
contains no cgo secp256k1 package.

**Consequences.** Dropping the tag from either place fails the build or that
test, not a release.

## 2. The native library is pinned by commit and verified by content

**Date:** 2026-12-06 · **Status:** accepted

**Decision.** cb-mpc, its wrapper and OpenSSL are built from immutable commits
and a checksummed source archive named in `build/versions.env`. The install is
verified by hashing its headers, archives and OpenSSL files against a stamp of
every input, including the compiler identity; any mismatch asks for a rebuild
instead of linking a library nobody checked. The wrapper is consumed through
the one `replace` directive this module carries.

**Consequences.** `mise run cbmpc` is idempotent and builds only when an input
changed (`build/cbmpc.sh --check` re-verifies on demand); tasks that compile native-linking code depend on it.

## 1. The API and the signing worker are separate processes

**Date:** 2026-12-06 · **Status:** accepted

**Decision.** The management HTTP API and the worker that holds encrypted key
shares run as two processes with separate database roles and ports. The API
graph is independently buildable without the native wrapper or cgo; only the
worker links the native library.

**Consequences.** Key material is confined to the worker process, and the API
can be built and tested without the native toolchain.
