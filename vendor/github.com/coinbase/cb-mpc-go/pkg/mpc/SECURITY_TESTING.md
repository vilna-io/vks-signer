# Security Testing Coverage

This document describes the current security-relevant automated coverage for the
`cb-mpc-go` wrapper itself.

It is intentionally scoped to the Go API, the CGO boundary, and test/demo
helpers in this repository. It does not claim deep cryptographic validation of
the upstream `cb-mpc` implementation.

## Active Test Suites

### `pkg/mpc/api_test.go`

Integration-style happy-path coverage for the shipped wrapper APIs:

The current package test suite directly exercises the exported `pkg/mpc`
surface for this pinned release, including protocol flows, helper constructors,
memory/sensitivity helpers, and callback bridges.

- ECDSA 2PC and MP additive flows
- ECDSA MP access-structure DKG / sign / refresh flows
- EdDSA 2PC and MP additive flows
- EdDSA MP access-structure DKG / sign / refresh flows
- Schnorr 2PC and MP additive flows
- Schnorr MP access-structure DKG / sign / refresh flows
- TDH2 additive and access-structure DKG / encrypt / verify / partial decrypt / combine flows
- PVE single-recipient, batch, and access-structure flows
- Advanced PVE helper paths:
  - built-in ECIES-P256 software key generation
  - RSA modulus and ECIES public-key helper constructors for HSM-backed keys
  - RSA / ECIES HSM callback decrypt paths for single, batch, and AC flows
  - custom KEM callback encrypt / verify / decrypt flow
- Key-blob helper round-trips:
  - ECDSA / EdDSA / Schnorr detach-private-scalar + attach-private-scalar
    round-trips for 2PC and MP additive key blobs

Security-relevant assertions in these tests include:

- all parties derive the same public key material for a shared protocol run
- designated signature receivers are the only parties that receive MP outputs
- refreshed AC key blobs preserve the original public key
- Ed25519 signatures verify against the derived public key
- ECDSA signatures are well-formed DER with positive `r`/`s` values
- Schnorr signatures have the expected x-only public key and output width
- TDH2 and PVE encrypt/verify/decrypt paths round-trip the expected plaintext
- detached/reattached key blobs preserve public keys, public shares, and
  signing usability

### `pkg/mpc/malicious_session_test.go`

Active negative coverage for shipped test helpers and selected failure modes:

- `mpctest.MaliciousTransport` behavior isolation and error messages
- dropped-message behavior for interactive protocols with explicit timeouts
- garbage-message injection causing at least one protocol participant to fail

These tests intentionally focus on wrapper-visible behavior rather than making
claims about Byzantine fault tolerance or upstream protocol proofs.

### `pkg/mpc/change_ac_test.go`, `change_ac_hostile_test.go`, `change_ac_process_test.go`

Coverage of `ECDSAMPChangeAC` and `EdDSAMPChangeAC`. Every test runs for both
schemes (secp256k1 ECDSA and Ed25519 EdDSA).

Functional flows in `change_ac_test.go`:

- 2-of-3 with one leaf replaced and 3-of-5 with two leaves replaced: every
  party ends with the same `sid`, every new blob carries the old public key,
  and every signing set of the new structure produces a valid signature
- an active quorum member that leaves the structure gets no blob, while an old
  leaf outside the quorum passes its blob and keeps a share
- "required AND 1 of 2": replacing the optional leaf works; replacing the
  required leaf is refused with a bad-argument error by every party before any
  message is sent
- a new party that reuses a lost leaf's name is refused and gets no output,
  while the quorum still reports local success
- an old blob and a new blob do not sign together under either structure
- argument validation: a quorum name outside the job, a missing structure, and
  an old leaf without its blob

The hostile tests in `change_ac_hostile_test.go` apply the check a caller must
make before relying on a change: every party of the new structure returned a
blob without error, all `sid` values are equal, and every minimal signing set
of the new structure produces a signature valid under the old public key. They
run in 2-of-3 and 3-of-5, and each case asserts which step of the check
rejects the run. H is one quorum member:

- H uses the blob of a different key generated under the same names
- H runs two honest executions and splits the other parties between them, in
  several partitions
- H flips one byte of one of its messages, at 16 positions spread evenly over
  each message (first and last byte included), or swaps its final messages to
  two recipients; the recipient of the altered message returns an error and
  no output
- H withholds its final message from one recipient, which returns the context's
  error and no output

Two more cases have no hostile quorum member:

- a network replays to one recipient the final messages of an earlier run with
  the same parties; the test pins that the recipient reproduces its earlier
  result and reports success, and that its `sid` differs from the other
  parties', so runs must be kept apart by the transport
- one party, a quorum member or a new party, is given a different quorum, new
  structure or old structure and returns an error

In every case some party returns an error or the `sid` values differ, so no run
gets as far as signing. No party other than H ends with a blob of a different
key. The relay fails the test if a hook did not act on the expected messages,
if a hook panics, or if a party fails with a network error other than its own
deadline.

`change_ac_process_test.go` runs each party of a 2-of-3 replacement in its own
OS process (the test binary re-executed), connected through a loopback TCP
router, and applies the same check. It is skipped under `-short`.

### `internal/cgo/binding_hardening_test.go`

Boundary and hardening coverage for the CGO layer:

- `cmem_t` / `cmems_t` round-trip conversions
- rejection of embedded NUL bytes in C strings
- access-structure validation (cycles, unreachable nodes, invalid thresholds)
- panic recovery in exported transport and PVE callback bridges
- oversized callback-output rejection before `C.int` truncation
- fast-fail validation for MP signature receivers and AC quorum inputs
- TDH2 AC parallel-slice contract validation

### `make sanitize-go`

Focused sanitizer coverage for the Go wrapper and CGO boundary:

- rebuilds `cb-mpc` with ASAN/UBSAN-style compiler and linker flags
- installs a sanitized public prefix for the wrapper to link against
- reruns `./internal/cgo` against that sanitized build by default

You can pass additional package arguments to `scripts/sanitize_go.sh` if you
want to expand the scope beyond the default hardening package.

This job is meant to catch wrapper-visible memory misuse and undefined behavior
that can be missed by normal Go tests alone.

## How To Run

Run the full wrapper test suite with the repository CGO environment:

```bash
bash scripts/go_with_cpp.sh go test ./...
```

Run focused sanitizer coverage for the wrapper + CGO boundary:

```bash
make sanitize-go
```

Run only the Go wrapper integration tests:

```bash
bash scripts/go_with_cpp.sh go test ./pkg/mpc
```

Run only the CGO hardening tests:

```bash
bash scripts/go_with_cpp.sh go test ./internal/cgo
```

## Important Limits

The current automated coverage does not claim:

- deep cryptographic review of upstream `cb-mpc`
- proof of constant-time behavior or side-channel resistance
- leak detection in every environment; the sanitizer job currently favors stable
  ASAN/UBSAN coverage for the Go+cgo boundary over always-on leak checking
- authenticated or confidential transport from `mpctest.NewMockNetwork`
- general Byzantine fault tolerance, collusion resistance, or replay resistance
- production readiness of example/demo code or dev certificate scripts

## Production Assumptions

The wrapper assumes that production callers provide their own `Transport`
implementation with:

- authenticated transport
- confidential transport
- stable globally unique party names in every interactive `Job2P` / `JobMP`
- reasonable message-size limits
- timeout/cancellation handling for stalled or malicious peers

`mpctest.NewMockNetwork`, `mpctest.MaliciousTransport`, and the example/demo
transports exist to test or demonstrate integration behavior. They are not
drop-in production transports.
