# VKS Signer

A threshold-signing node with separate management API and key-share worker processes.

VKS Signer is a self-hosted threshold-signing node. It separates the management HTTP API from the worker that holds encrypted key shares and participates in signing over authenticated gRPC.

## Quick start

The [Docker Compose bundle](deploy/compose.yaml) starts PostgreSQL, runs migrations, waits for the signing worker to become ready and starts the management API. Release images are signed. Pick a release tag, verify its image with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) and download the bundle that matches it into a new directory, then configure and start it as [first launch](docs/first-launch.md) describes:

```sh
VERSION=vX.Y.Z
REPOSITORY=ghcr.io/vilna-io/vks-signer
DIGEST="$(docker buildx imagetools inspect "$REPOSITORY:$VERSION" --format '{{.Manifest.Digest}}')"
cosign verify "$REPOSITORY@$DIGEST" \
  --certificate-identity https://github.com/vilna-io/vks-signer/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com > /dev/null
IMAGE="$REPOSITORY@$DIGEST"
docker pull "$IMAGE"
test "$(docker image inspect "$IMAGE" --format '{{index .Config.Labels "org.opencontainers.image.version"}}')" = "$VERSION"
mkdir -m 0700 vks-signer
cd vks-signer
REVISION="$(docker image inspect "$IMAGE" --format '{{index .Config.Labels "org.opencontainers.image.revision"}}')"
curl --fail --fail-early --location --remote-name-all \
  "https://raw.githubusercontent.com/vilna-io/vks-signer/${REVISION}/deploy/{compose.yaml,.env.example,postgres-init.sql,Caddyfile,update.sh}"
chmod 0755 update.sh
cp .env.example .env
chmod 0600 .env
```

The API requires local authentication. Images published before the first signed release are unsigned, and both `cosign verify` and `update.sh` refuse them; a node running one can still move to a signed release with `update.sh`. Set `SIGNER_IMAGE` in `.env` to the verified `$IMAGE`, and keep the node up to date with `./update.sh --signer vX.Y.Z`, which verifies the release the same way ([updates](docs/first-launch.md#updates)). This is an early version with a short support window: the Hub may announce a deadline in its answer, and the project's practice is to announce mandatory updates in the release notes as well. See [releases and Hub support](docs/overview.md#releases-and-hub-support).

## Binaries

| Binary | Role | Docs |
|---|---|---|
| `api` | Authenticated management HTTP API for pairing, approvals, transactions and audit. | [Overview](docs/overview.md) |
| `signer` | Key-share worker owning node identity, authenticated relay envelopes and native signing attempts. | [Overview](docs/overview.md) |

## Development

```sh
mise install
mise run check
```

Native compilation supports Linux and macOS on amd64 and arm64. Docker builds target Linux. The API dependency graph deliberately excludes the native wrapper and CGO. The worker requires the pinned native/OpenSSL tuple; see [development](docs/development.md).

## Documentation

| Document | What it answers |
|---|---|
| [Overview](docs/overview.md) | What the node is for, who calls it, what it owns and promises, and what it does not do |
| [First launch](docs/first-launch.md) | Installing, starting, updating and recovering a node |
| [Development](docs/development.md) | Tasks, the native library, tests and generated files |
| [Environment reference](docs/environments.md) | Every variable each binary declares, generated from the config structs |
| [PostgreSQL and recovery](docs/postgres.md) | Roles, grants, provisioning, backup and restore |
| [Owner provisioning and recovery](docs/local-auth-operations.md) | Local owner activation, credentials and recovery |
| [Cryptographic requirements](docs/reference/cryptographic-requirements.md) | The protocol and key-handling requirements |
| [Compatibility and security constraints](docs/reference/security-constraints.md) | What must not change |
| [Release requirements](docs/release.md) | What a release needs before it ships |

A catalog that reads [`catalog-info.yaml`](catalog-info.yaml) serves the same documents as a site rooted at [`docs/index.md`](docs/index.md). Contributor checks publish and deploy nothing. To report a vulnerability, follow the [security policy](SECURITY.md).

## License

[Apache-2.0](LICENSE)
