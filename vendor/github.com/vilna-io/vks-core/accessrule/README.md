# accessrule

Pure validation and minimal-quorum enumeration for
`ALL(required) AND K_OF(optional)`. This is not application authorization or an
MPC backend: it computes allowed signer sets, not cryptographic enforcement.

Required participants must be encoded in the backend DKG access structure.
Replacing `owner AND 1-of(a,b)` with ordinary 2-of-3 plus an application check
does not satisfy this contract. Backend qualification must bypass application
checks and demonstrate that `{a,b}` alone cannot create a valid signature.

## Rules

`Validate(participants)` requires 2–5 participants, no duplicate or overlapping
required/optional members, complete correspondence with the participant roster,
and `0 <= Threshold <= len(Optional)`. A nonempty optional set requires a
positive threshold. Threshold zero requires a nonempty required set. At most
16 minimal quorums are allowed; the combination count is bounded before enumeration.

`MinimalQuorums` includes every required member and each threshold-sized optional
combination. Members and quorums are sorted lexicographically by raw UUID bytes.
`Authorizes` accepts supersets containing all required members and enough optional
members. Removing any member of a minimal quorum must break authorization.
`MinSigningSetSize` is the size every minimal quorum shares: the number of
required members plus the threshold.

For `owner AND 1-of(a,b)`, the minimal quorums are `{owner,a}` and `{owner,b}`;
`{a,b}` is never authorized.

## Encoding and errors

`Canonicalize` returns a sorted copy. `Canonical` encodes version, required list,
threshold and optional list as distinct fields; moving a signer between lists
must change the hash. `Decode` is the strict inverse. `Hash` uses
`VKS_ACCESS_STRUCTURE_V1` through [canonical](../canonical/README.md).

Validation failures wrap `ErrRuleInvalid`. Identity fingerprints, pairing and
suite compatibility belong to manifest validation, not this package.
