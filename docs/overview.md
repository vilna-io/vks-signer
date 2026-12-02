# Architecture

Two processes share a PostgreSQL database and a protected signer data directory. The signer worker owns key shares and cryptographic sessions. The management API owns local users, sessions, approvals, settings and pairing; it cannot read the key-material table. Neither process applies migrations at startup.

Application services depend on domain ports. Infrastructure adapters implement those ports; transport handlers translate validated requests. Generated contract types remain at the transport boundary, rather than becoming domain models. Chain families own transaction preparation and approval views. Approval does not change the bytes the native protocol signs.

The worker maintains an authenticated outbound gRPC relay connection. Health startup observers and the local gRPC supervisor test are independent of the retired measurement harness. Local owner activation and node naming do not gate worker signing.

A local participation completion is not a collected signature: only a stored signed result counts as signed. Persisted completion prevents inappropriate reminting after reconnect. Protocol bytes, approval rules and database privilege boundaries are compatibility constraints.

The API is independently buildable without the native wrapper or CGO. The worker links the qualified cb-mpc/OpenSSL tuple. The `gofuzz` build tag selects go-ethereum's pure-Go secp256k1 implementation to avoid linking two C implementations.

See [PostgreSQL](postgres.md) and [owner recovery](local-auth-operations.md) for operational boundaries.
