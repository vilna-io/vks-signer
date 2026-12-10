# One image for every cmd/ binary (api, signer), the health probe, the migration
# tool and the SQL it applies. The runtime stage is the last stage. Native inputs
# are pinned in build/versions.env. The optional native-candidate stage consumes an
# explicit source context (--build-context cbmpc-source=<dir>).
ARG GO_VERSION=supplied-by-mise-run-docker-build
ARG NATIVE_STAGE=native-published

# Native compilation uses the target architecture and libc. The builder is on
# Debian 12 while the runtime is Debian 13: the libc direction holds (the builder's
# is older), and moving the builder to Debian 13 waits for the qualification stage
# to pass on both architectures.
FROM golang:${GO_VERSION}-bookworm AS native-toolchain

# OpenSSL needs Perl; the upstream public-install script needs rsync.
# CMake is installed separately from the asset recorded in mise.lock.
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential \
      perl \
      python3 \
      git \
      curl \
      ca-certificates \
      binutils \
      rsync \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# Copy native build inputs first so application edits can reuse the native layer.

COPY mise.lock go.mod /src/

# Verify the selected CMake asset against the checked-in tool lock.
ARG CMAKE_VERSION=4.5.1
ARG TARGETARCH
RUN set -eu; \
    case "${TARGETARCH}" in \
      arm64) cmake_asset="cmake-${CMAKE_VERSION}-linux-aarch64.tar.gz"; \
             cmake_sha256="3bec208f11ed96c173032eeaf97937c54dd246acefee22acd7794a6b4e70d536" ;; \
      amd64) cmake_asset="cmake-${CMAKE_VERSION}-linux-x86_64.tar.gz"; \
             cmake_sha256="83b71181fb62b4fe8f26067a9321448572e7a43bd04ff6c7f54a24c33698f16d" ;; \
      *)     echo "unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    url="https://github.com/Kitware/CMake/releases/download/v${CMAKE_VERSION}/${cmake_asset}"; \
    grep -qF "${url}" mise.lock \
      || { echo "CMake pin drift: mise.lock does not name ${url}" >&2; exit 1; }; \
    grep -qF "sha256:${cmake_sha256}" mise.lock \
      || { echo "CMake pin drift: mise.lock does not carry sha256:${cmake_sha256}" >&2; exit 1; }; \
    curl -fsSL --retry 3 -o /tmp/cmake.tar.gz "${url}"; \
    echo "${cmake_sha256}  /tmp/cmake.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/cmake.tar.gz -C /usr/local --strip-components=1; \
    rm /tmp/cmake.tar.gz; \
    cmake --version

# Use the same native acquisition and compilation script as the host tasks.

COPY build/versions.env build/cbmpc.sh /src/build/
FROM native-toolchain AS native-published
# Source acquisition is public and separate from native compilation.
RUN ./build/cbmpc.sh --acquire
RUN ./build/cbmpc.sh

FROM native-toolchain AS native-candidate
COPY --from=cbmpc-source / /native-wrapper/
RUN ./build/cbmpc.sh --source-root /native-wrapper

FROM ${NATIVE_STAGE} AS build

# Application sources do not invalidate the earlier native build layers.

COPY . .

ARG VERSION="undefined"
ARG COMMIT="unknown"
ARG BUILD_TIME="unknown"

# The Linux OpenSSL recipe installs libraries under lib64.
ARG TARGETARCH
ENV CGO_ENABLED=1 \
    CGO_CFLAGS="-I/src/build/.work/native-v0.2.2/install/public/Linux-${TARGETARCH}/include" \
    CGO_CXXFLAGS="-I/src/build/.work/native-v0.2.2/install/public/Linux-${TARGETARCH}/include" \
    CGO_LDFLAGS="-L/src/build/.work/native-v0.2.2/install/public/Linux-${TARGETARCH}/lib -L/src/build/.work/native-v0.2.2/openssl/Linux-${TARGETARCH}/lib64" \
    GOFLAGS="-tags=gofuzz"

# Use the same gofuzz tag as mise to prevent duplicate native secp256k1 symbols.
# Build every command and the vendored health probe. Keep the loop outside
# an &&/|| list so set -e stops on failure of any target.
RUN set -eu; \
    for dir in ./cmd/*/; do \
      name=$(basename "$dir"); \
      go build -mod=vendor -trimpath \
        -ldflags="-s -w \
        -X github.com/vilna-io/vks-signer/internal/appinfo.Version=${VERSION} \
        -X github.com/vilna-io/vks-signer/internal/appinfo.Commit=${COMMIT} \
        -X github.com/vilna-io/vks-signer/internal/appinfo.BuildTime=${BUILD_TIME}" \
        -o "/out/$name" "$dir"; \
    done; \
    go build -mod=vendor -trimpath -ldflags="-s -w" \
      -o /out/health github.com/gokern/probez/cmd/health

# Precreate traversable SQL parents: `COPY --chmod=0644 ...*.sql` in the runtime
# stage applies its mode to the directories it creates as well, and a directory
# without the execute bit cannot be entered by uid 65532, so `migrate` would fail
# to open its own source.
RUN mkdir -p /out/db/migrations && chmod 0755 /out/db /out/db/migrations

# Retain exact legal texts, not build metadata (which contains local paths).
# The installed source pointer works for both published and candidate inputs.
RUN set -eu; \
    notices=/notices; \
    mkdir -p "$notices/vks-signer" "$notices/native/cb-mpc-go" "$notices/native/cb-mpc" "$notices/go"; \
    cp LICENSE "$notices/vks-signer/LICENSE"; \
    cp /usr/local/go/LICENSE "$notices/go/LICENSE"; \
    cp /usr/local/go/PATENTS "$notices/go/PATENTS"; \
    sh build/collect-notices.sh "$notices" vendor /src/vendor; \
    . build/versions.env; \
    source_root=$(cat "/src/${CBMPC_PREFIX}/Linux-${TARGETARCH}/.vks-source"); \
    cp "$source_root/LICENSE" "$notices/native/cb-mpc-go/LICENSE"; \
    cp "$source_root/cb-mpc/LICENSE.md" "$notices/native/cb-mpc/LICENSE.md"; \
    mkdir -p "$notices/native/cb-mpc/secp256k1"; \
    cp "$source_root/cb-mpc/vendors/secp256k1/COPYING" "$notices/native/cb-mpc/secp256k1/COPYING"; \
    curl -fsSL --retry 3 -o /tmp/openssl.tar.gz \
      "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz"; \
    echo "${OPENSSL_SHA256}  /tmp/openssl.tar.gz" | sha256sum -c -; \
    mkdir /tmp/openssl-notices; \
    tar -xzf /tmp/openssl.tar.gz -C /tmp/openssl-notices; \
    sh build/collect-notices.sh "$notices" native/openssl "/tmp/openssl-notices/openssl-${OPENSSL_VERSION}"; \
    rm -rf /tmp/openssl.tar.gz /tmp/openssl-notices

# Execute native validation on the target architecture, not the build host.
FROM build AS qualification
RUN ./build/cbmpc.sh --check \
 && bash build/tests/provenance.sh \
 && go test ./internal/infrastructure/cbmpc/... -count=1 -v \
 && go test ./internal/infrastructure/cbmpc/ \
      -run '^(TestForbiddenQuorumCannotSign|TestAuthorizedQuorumsSign)$' -count=10 -timeout 30m -v

# Build only the PostgreSQL migration driver with the selected Go toolchain.
# It is pure Go and can be cross-compiled independently of the native signer.
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION} AS migrate-tool
# MIGRATE_VERSION is supplied from the mise gomigrate pin.
ARG MIGRATE_VERSION=supplied-by-mise-run-docker-build
ARG TARGETOS
ARG TARGETARCH
ENV GOOS=${TARGETOS} GOARCH=${TARGETARCH} CGO_ENABLED=0
WORKDIR /tool
COPY build/collect-notices.sh /tool/collect-notices.sh

RUN go mod init migratetool \
 && go mod edit -require=github.com/golang-migrate/migrate/v4@${MIGRATE_VERSION} \
 && go build -mod=mod -trimpath -tags postgres \
    -ldflags="-s -w -X main.Version=${MIGRATE_VERSION}" \
    -o /out/migrate github.com/golang-migrate/migrate/v4/cmd/migrate

# Resolve the modules actually linked into migrate, including the CLI itself.
RUN set -eu; \
    go list -deps -tags postgres -f '{{if .Module}}{{.Module.Path}}{{end}}' \
      github.com/golang-migrate/migrate/v4/cmd/migrate > /tmp/modules; \
    sort -u /tmp/modules > /tmp/unique-modules; \
    while read -r module; do \
      [ -n "$module" ] || continue; \
      directory=$(go list -m -f '{{.Dir}}' "$module"); \
      [ -n "$directory" ]; \
      sh /tool/collect-notices.sh /notices/migrate "$module" "$directory"; \
    done < /tmp/unique-modules; \
    mkdir -p /notices/migrate/go; \
    cp /usr/local/go/LICENSE /usr/local/go/PATENTS /notices/migrate/go/; \
    go clean -modcache -cache

# CGO requires glibc and libstdc++; use cc rather than the static runtime image.
FROM gcr.io/distroless/cc-debian13:nonroot
WORKDIR /app

COPY --from=build        /out/         /app/
COPY --from=migrate-tool /out/migrate  /app/migrate
COPY --from=build        /notices/ /usr/share/licenses/vks-signer/
COPY --from=migrate-tool /notices/ /usr/share/licenses/vks-signer/

# Migrations only: the glob keeps any other file out of the directory, and the
# explicit mode makes the files readable whatever the checkout's modes are.
COPY --chmod=0644 database/postgres/migrations/*.sql /app/db/migrations/

# Repeat build-identity arguments in this stage so image labels match the binaries.
ARG VERSION="undefined"
ARG COMMIT="unknown"
ARG BUILD_TIME="unknown"
LABEL org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.created="${BUILD_TIME}"

# /app/health needs this and exits without it, and an ENV outranks a binary's own
# default. The API's default is 8002; the worker's is 8003, so every deployment of
# the worker names its port (the published compose file sets HEALTH_PORT=8003).
ENV HEALTH_PORT=8002

# The API defaults to loopback. Set SIGNER_API_ADDRESS=0.0.0.0:8080
# when running /app/api if the API must be reachable outside the container.
EXPOSE 8002 8080

# A numeric non-root identity permits container-runtime validation.
USER 65532:65532

# Read by `docker run` and Compose (`service_healthy`); Kubernetes ignores it.
HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=3 \
    CMD ["/app/health"]

# Distroless has no shell. Override the entrypoint to select another bundled binary.
# published default: deploy/compose.yaml
ENTRYPOINT ["/app/signer"]
