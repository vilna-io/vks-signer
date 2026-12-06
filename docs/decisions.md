# Decision log

Decisions this repository made for itself, newest first. An entry is added when
a choice is made and is never rewritten afterwards: a decision that stops
holding gets a new entry, and the old one keeps its number with its status
changed to name the entry that replaced it.

This log starts on 2026-12-06, so the entries below were written down on one
day; each records a decision the code already embodied. Everything after them
is dated when it was decided.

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
