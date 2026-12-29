# Development

Run commands from this repository root with mise. No adjacent checkout is required. Every command runs through mise: `go` and the linters are pinned in `mise.toml` and are not assumed to be on `PATH`.

## Prerequisites

- mise, at least the `min_version` in `mise.toml`;
- `git`, `bash`, `awk`, `grep`, `sed` and `perl`;
- network access (tools, modules, the native sources, the vulnerability database);
- a C/C++ toolchain, `curl` and `rsync` for the native cb-mpc library (`cmake` is pinned by mise);
- a Docker engine, only for the tasks tagged `docker` (`mise tasks ls --tag docker`): the test suite, `schema:dbml`, `docker:build`, `docker:test` and `docker:smoke`.

With these, a fresh clone passes the static gate:

```sh
mise install
mise run check
```

`check` builds the native library itself the first time (`mise run cbmpc`, about a minute). The task is skipped while `build/cbmpc.sh`, `build/versions.env` and `go.mod` are older than the installed library; run `./build/cbmpc.sh --check` to re-verify the install on demand, for example after a compiler change, which the skip does not notice. Every task that compiles or type-checks code linking the library depends on that task, so nothing else has to be run first.

Commit `mise.lock` and its generated `.mise/locks` sidecars together. Locked tool installation requires both; an existing local tool cache can hide a missing sidecar. `mise run lint:locks` fails when a sidecar is not tracked.

## Tasks

| Task | What it does |
|---|---|
| `mise run check` | Every static gate: lint, architecture, documentation, catalog, goroutine-leak barriers, module pins and tidiness, vulnerabilities. No Docker, no database, no tracked file rewritten. |
| `mise run test` | The whole suite, fast: no race detector, no coverage. Packages that need PostgreSQL start their own container. |
| `mise run test:cover` | The same suite under the race detector with a coverage profile (`coverage.txt`), the one pass CI makes. |
| `mise run test:qualification` | The large tests in `internal/qualification_test`: the API binary built with `-tags qualification` receives a real SIGTERM, with and without a failing cleanup, and its exit code and log lines are read. Needs Docker. `test` and `test:cover` leave the package out; `check` compiles and links it through `lint:qualification`. |
| `mise run test:native-provenance` | Rejects a changed public header, archive or input stamp through the real consumer verifier. |
| `mise run test:quorum` | Ten native protocol runs of the authorized and forbidden quorums. |
| `mise run generate` | Regenerates enums, Wire injectors, SQL code, the environment reference, mocks and vendor. |
| `mise run verify` | Runs `generate` and fails when it moved a committed file. It rewrites tracked files, so it is not part of `check`. |
| `mise run schema:dbml`, `mise run schema:check` | Regenerate or verify `database/postgres/schema.dbml` from a disposable PostgreSQL started for the run. |
| `mise run migrate -- up\|down\|version` | Apply, roll back or inspect migrations against `POSTGRES_MIGRATE_URL` (for example in `.env.local`). |
| `mise run db:create` | Creates the persistent developer database `vks_signer` with public toy credentials; needs `psql` and a server named by `VKS_SIGNER_POSTGRES_ADMIN_URL`. It is not production provisioning, and no other task depends on it. |
| `mise run build [name]` | Builds `./cmd/<name>` (all commands without a name) into `./bin`, stamped with `git describe` and a `-dirty` suffix for a modified tree. Only a build of a release or pre-release tag announces its release to the Hub; any other build announces `0.0.0` ([releases and Hub support](overview.md#releases-and-hub-support)). |

A few tasks have no name because the native command is the same command:

| Instead of | Run |
|---|---|
| `install` | `mise install`, then `mise run cbmpc` for the native library |
| `fmt` | `mise x -- golangci-lint fmt` |
| `lint:fix` | `mise x -- golangci-lint run --fix ./...` |
| `test:race` | `mise run test:cover` |
| `check:database` | `mise run test` and `mise run schema:check` |
| `cbmpc:acquire`, `cbmpc:build` | `mise run cbmpc` |
| `cbmpc:check` | `./build/cbmpc.sh --check` |

Per-repository `go test` flags live in the committed `.env` as `GO_TEST_FLAGS`; per-machine overrides go in `.env.local`.

## Native library

Acquisition is part of the same task as compilation. Native inputs are immutable commits in `build/versions.env`; installation uses public headers and archives with validation enabled. Verification rejects changed source, recipes, compiler identity, headers, archives and OpenSSL artifacts, and `mise run test:native-provenance` exercises corruption rejection.

## Generated files

`mise run generate` regenerates enums, Wire injectors, SQL code, environment reference, mocks and vendor using their existing owners (`go generate` directives next to the code, and `configs/generate.go` for the config-driven generators). `mise run verify` runs it and compares the working tree before and after, so it needs the files it checks to be committed or at least stable. Preserve `wireinject` and `gofuzz`: they serve different purposes.

## Database

Each test package that needs PostgreSQL starts one PostgreSQL container from its `TestMain` (`pgtest.Postgres`, started by `testinfra.Start`); nothing is read from the environment and no server has to exist beforehand. At start the container gets two template databases, built once: one with the development logins' grants only, made by the provisioning SQL, and one with every migration applied, made by the shipped migrations through the `migrate` CLI. Each test gets its own copy of the migrated template (`pgtest.Clone`), dropped when the test ends; a test of the migration chain on a fresh database starts from a copy of the empty template (`pgtest.Empty`) and runs the migrations itself. A test opens every further connection to its copy through the copy itself (`Pool`, `Conn`, `DSN`, `AdminConn`), each with the width it declares, and helpers that build its initial state write through its one owner pool (`Fixtures`). The copy's `CONNECTION LIMIT` is twice the most it has had charged at once; a "too many connections for database" error from a test means a connection opened outside these methods.

A package whose provider is declared `pgtest.Postgres(dir, pgtest.WithShared())` also gets one shared database, a copy of the migrated template made at start and kept for the whole binary, every `-count` iteration included. A test on it (`pgtest.Shared(t).Pool`) opens a pool of its own, closed at its cleanup, and sees every other test's committed rows, so it qualifies only if it mints every key it reads or writes, counts and lists only rows under those keys, and runs nothing over the whole database: no sweep, eviction or node-wide bound, no singleton row, no migration, DDL, trigger or `pg_locks` read, and no lock another test could take. Everything else takes a copy of its own. The shared database's `CONNECTION LIMIT` is, like a copy's, twice the most its pools have had charged at once and is never lowered, so "too many connections for database" means the same on both: a connection opened outside the harness. The database itself is charged to no lane; its pools are.

A package's expensive initial state, such as parties that have been through their ceremonies, can be built once per test binary as named template databases (`pgtest.Built`), lazily: the first test that asks for a key starts its build, and every test that asks for that key gets the same result, or the same failure with its cause. A build runs in a goroutine of the provider, one build at a time, and its builders take a `*pgtest.Build` where a test's take its `*testing.T` (both are a `pgtest.Setup`). When the build function returns and its cleanups have closed its pools, every database it created is sealed as a template (`signer_built_<n>`); a test copies one with `pgtest.CloneOf`, charged to its lane like `Clone`. A lane holds copies of built templates or pools on the shared database, never both. Files a build writes go under its `TempDir`, in a run directory the provider makes in the system's temporary directory (never under the module) and removes when it stops, such as the parties' master key files of random test identities, whose sealed data lives in the container's templates. A panic, `-timeout` or a kill ends the binary without that stop and leaves the run directory behind, as it leaves the tests' own temporary directories; nothing sweeps it.

Nothing in the harness waits for another test; the one wait is for a build, which waits for no test. Every copy and connection is charged to the lane of the test that opens it, the parallel unit of `go test` it runs in: a lane holds at most 8 copies and 128 connections, and a charge beyond that fails the test, naming what the lane holds. A build is charged to the build lane, which has the same budget and belongs to no test. Each package's server admits `2 × (-test.parallel + 1) × 128 + 7` clients (every lane, the build lane included, at its budget twice over, the administrator pool and PostgreSQL's superuser reserve), so its limit follows `-parallel`. The budget holds while tests keep three rules. The harness checks the first two and names the test that breaks them; PostgreSQL refuses connections past the third, with the "too many connections for database" error:

- a test creates a database after `t.Parallel()`, or in a test that never calls it;
- a test that holds a database runs its subtests in sequence;
- every connection to a test database is opened through `pgtest`.

`mise run schema:dbml` starts a container of its own; with `POSTGRES_ADMIN_URL` set to a plain libpq URL it creates a uniquely named scratch database on that server instead and drops it when it finishes. Never supply production credentials to development tasks.

## Images and release qualification

```sh
mise run build
mise run docker:build --tag local
mise run docker:test
mise run docker:check
```

`docker:build` builds for the engine's own platform and loads the result; it never pushes. `docker:check` is the whole local proof of the image: `docker buildx build --check` on the Dockerfile, a build, `docker:prove` on what it built, and removal of the tag it made. `docker:prove <image> [<revision>]` asserts the image contract without a network: numeric user `65532:65532`, no `GOMEMLIMIT` or `GOMAXPROCS`, an environment of `PATH`, `SSL_CERT_FILE` and `HEALTH_PORT` only, a health check that runs `/app/health`, full 40-hex revision label, exactly the `cmd/` binaries plus `/app/health`, `/app/migrate` and the migrations' `*.sql` files under `/app`, and a restricted run (read-only root, no capabilities, no new privileges, no network) of each binary's `--version`, `migrate -version` and `/app/health`. `lint:docker` is the static half and runs in `check`.

Docker uses the same acquisition/build script and pins as local development. Tests requiring PostgreSQL fail when the container cannot start; they are never skipped. Keep API graph, health, gRPC supervision, auth/approval, provider and architecture boundary tests.

For release qualification, use a recent Docker Engine with Buildx and mise. Run
each target on a native Linux host of that architecture; QEMU execution is useful
local evidence but must be recorded as emulated, not native qualification.

```sh
export RELEASE_VERSION=v0.2.0-rc.1
export RELEASE_COMMIT=$(git rev-parse HEAD)
export RELEASE_BUILD_TIME=$(date -u +%Y-%m-%dT%H:%M:%SZ)
platform=linux/arm64 # use linux/amd64 on an AMD64 runner
mise run docker:test --platform "$platform"
mise run docker:build --platform "$platform" --tag candidate --archive image.tar
mise run docker:smoke --platform "$platform" --tag candidate
```

`docker:test` executes native adapter/provenance/quorum checks in the target build
stage, forcing execution even when compilation is cached.
`docker:smoke` never rebuilds: it runs the already-built runtime artifact and owns
all disposable PostgreSQL, network and process state. It starts the worker first,
then the API against the same ephemeral tmpfs-backed custody volume, following
the [first-launch sequence](first-launch.md), and stops API before worker.
Its logs include host and
target architecture. It needs permission to create Docker networks, containers
and tmpfs mounts, and access to pull PostgreSQL 18. The archive is ready for
promotion only after both native tests and runtime smokes pass. For explicit
reviewed candidate native sources, pass the same `--source-context` to both
build commands; omit it to exercise the pinned public acquisition path.

The runtime image retains the root license and upstream legal texts under
`/usr/share/licenses/vks-signer/`: the vendored Go dependency notices, Go runtime
license/patent files, cb-mpc-go and cb-mpc licenses (including its compiled-in
secp256k1 vendor) from the selected native source, OpenSSL notices from its
checksum-pinned source archive, and notices for
modules linked into the separately built migrate CLI. Both published and
candidate native builds use the same collection path. Missing licenses fail the
image build. Only legal texts are copied, not native provenance files or source
checkout paths. The distroless base retains its own distribution notices.

To inspect an image without a runtime shell:

```sh
container=$(docker create vks-signer:local)
docker cp "$container:/usr/share/licenses/vks-signer" ./image-licenses
docker rm "$container"
```
