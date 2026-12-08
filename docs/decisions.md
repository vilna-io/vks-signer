# Decision log

Decisions this repository made for itself, newest first. An entry is added when
a choice is made and is never rewritten afterwards: a decision that stops
holding gets a new entry, and the old one keeps its number with its status
changed to name the entry that replaced it.

This log starts on 2026-12-06, so the entries below were written down on one
day; each records a decision the code already embodied. Everything after them
is dated when it was decided.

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
