# VKS Signer

A threshold-signing node with separate management API and key-share worker processes.

[Apache-2.0 license](LICENSE) · [Security reporting](SECURITY.md)

VKS Signer is a self-hosted threshold-signing node. It separates the management HTTP API from the worker that holds encrypted key shares and participates in signing over authenticated gRPC.

## Get started

Follow [first launch](docs/first-launch.md) using the [Docker Compose bundle](deploy/compose.yaml). It starts PostgreSQL, runs migrations, waits for the signing worker to become ready and starts the management API. Images use `latest`; building from source is optional. Keep the node up to date using the documented update steps. The API requires local authentication.

## Development

```sh
mise install
mise run check
```

Native compilation supports Linux and macOS on amd64 and arm64. Docker builds target Linux. The API dependency graph deliberately excludes the native wrapper and CGO. The worker requires the pinned native/OpenSSL tuple; see [development](docs/development.md).

## Documentation

- [Overview](docs/overview.md)
- [First launch](docs/first-launch.md)
- [Development](docs/development.md)
- [Decision log](docs/decisions.md)
- [Environment reference](docs/environments.md)
- [PostgreSQL and recovery](docs/postgres.md)
- [Owner provisioning and recovery](docs/local-auth-operations.md)
- [Cryptographic requirements](docs/reference/cryptographic-requirements.md)
- [Compatibility and security constraints](docs/reference/security-constraints.md)
- [Release requirements](docs/release.md)
- [Documentation index](docs/index.md)

No production deployment or publication is performed by contributor checks.
