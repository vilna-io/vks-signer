# Development

Run commands from this repository root with mise. No adjacent checkout is required.

```sh
mise install
mise run cbmpc:acquire
mise run cbmpc:build
mise run cbmpc:check
mise run check
```

Commit `mise.lock` and its generated `.mise/locks` sidecars together. Locked tool installation requires both; an existing local tool cache can hide a missing sidecar.

Acquisition is separate from compilation. Native inputs are immutable commits in `build/versions.env`; installation uses public headers and archives with validation enabled. Verification rejects changed source, recipes, compiler identity, headers, archives and OpenSSL artifacts. `mise run test:native-provenance` exercises corruption rejection.

`mise run generate` regenerates enums, Wire injectors, SQL code, environment reference, mocks and vendor using their existing owners. `mise run verify` compares generation in an isolated temporary copy; it does not regenerate and restore the working tree. Preserve `wireinject` and `gofuzz`: they serve different purposes.

`mise run check` runs source checks and isolated generated verification. Native headers must already be installed for type checking. `mise run check:database` creates a disposable PostgreSQL container, runs schema checks and complete tests, then removes the container. `mise run schema:check` and `mise run schema:dbml` also own disposable servers; schema generation writes DBML, while schema verification uses an isolated copy. `mise run db:create` is a local toy-credential helper, not production provisioning. Never supply production credentials to development tasks.

```sh
mise run build
mise run docker:build --tag local
mise run docker:test
```

Docker uses the same acquisition/build script and pins as local development. Tests requiring PostgreSQL fail when the required test database is unavailable. Keep API graph, health, gRPC supervision, auth/approval, provider and architecture boundary tests.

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
