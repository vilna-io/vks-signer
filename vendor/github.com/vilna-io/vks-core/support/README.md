# support

Release versions, minor lines, capability names, the signed support policy and
the signed refusal that a coordination hub and a signer node use to talk about
software versions.

## Contract

`ParseRelease` accepts only `MAJOR.MINOR.PATCH` in decimal: no leading zeros,
no `v` prefix, no pre-release or build suffix, no surrounding space, and each
number at most 999999 (`MaxReleaseNumber`). `Release.Validate` refuses a
release built with a larger number. `Release.String` returns the same form.
`Release.Compare` and `Line.Compare` return -1, 0 or 1. `Release.Line` drops
the patch number; `Line.String` renders it as `MAJOR.MINOR`.

`ParseCapability` accepts names matching
`^[a-z][a-z0-9]*(\.[a-z0-9]+)+\.v[1-9][0-9]*$` of at most 64 bytes, such as
`transaction.sign.v1`. A well-formed name this build has never seen is valid;
only malformed names fail. `NormalizeCapabilities` parses a list, sorts it in
byte order and refuses duplicates and more than 64 entries, the form a signed
body needs. `CapabilitySet` gives a `Set` with `Has` and `Missing`.
`FamilyV1` builds `family.<id>.v1` without checking that the family is known.

Names this package defines:

- `vault.accept.v1`: vault acceptance.
- `account.dkg.v1`: account key generation.
- `account.activate.v1`: account activation.
- `transaction.sign.v1`: transaction signing.
- `vault.revise.v1`: vault version revisions.
- `account.backup.v1`: share backups.
- `account.restore.v1`: share restore.

## Support policy

A `Policy` lists the minor lines a hub accepts, ascending and unique, at most
64. Every line but the newest has a deadline (`SupportedUntilUnixMs`); a line
may also name a `MinimumPatch` enforced from `MinimumPatchFromUnixMs`.
`Validate` checks this shape and returns `ErrInvalid`; it does not check the
signature. It also refuses numbers above 999999 (`MaxReleaseNumber`, which has
no wire form) in a line or its patches, an issue or release time that is not
positive, a negative deadline, a minimum patch without a positive enforcement
time, an enforcement time without a minimum patch, and a line detail longer
than 256 bytes (`MaxDetailBytes`) or not valid UTF-8.

`Evaluate(release, now)` applies these rules in order:

1. A line newer than every policy line is admitted as supported, so a signer
   may update before the policy does.
2. A line the policy does not list is refused with `line_unknown`.
3. A line at or past its deadline is refused with `line_expired`.
4. A patch below the line's minimum is refused with `patch_required` once that
   minimum is enforced.
5. Anything else is admitted. The status names the newest release the policy
   knows (or the evaluated release when it is a newer patch), whether an
   update is available, and the earliest deadline the release faces: its
   line's deadline, or the moment a pending mandatory patch is enforced.

An admitted status carries a reason only while a mandatory patch is pending:
`patch_required`, with `UpdateRequired` set. A line that only has a deadline
gives the deadline and the line's detail but no reason. A refusal carries
`line_unknown`, `line_expired` or `patch_required`. Reasons are an open
vocabulary: a receiver may meet one this build does not name.

A refusal carries `MinimumRelease`: the oldest release the policy accepts now
on the refused release's own line or a newer one, never an older line. On a
policy that passes `Validate` it is never `0.0.0`.

## Signed bodies

Both bodies are encoded positionally through `canonical` and signed with the
hub's identity key. The signature never covers itself.

`NewPolicy` builds a policy at `PolicyVersion`, runs `Validate` and signs it
under `VKS_SUPPORT_POLICY_V1`. The fields are version, hub id, issued at, and
the lines as one repeated field; each line is a body of exactly eight fields:
major, minor, latest patch, released at, supported until, minimum patch,
minimum patch from and detail. `DecodePolicy` reverses `Canonical`: it reads
the version first and returns `ErrUnsupported` for another one, returns
`ErrInvalid` for malformed bytes, trailing bytes or a policy that fails
`Validate`, and leaves `IdentitySignature` nil. `Verify` checks the version
and then the signature; it does not run `Validate` again. A policy that
verifies may still not be the one to apply: the caller checks that `HubID` is
the hub it enrolled with, and does not replace a policy with one whose
`IssuedAtUnixMs` is older, because an intermediary can replay an older validly
signed policy.

`NewRefusal` signs a `Refusal` under `VKS_SUPPORT_REFUSAL_V1`. It names the
refused signer hello by its 32-byte nonce, carries the minimum release as its
`MAJOR.MINOR.PATCH` string (refused if it is `0.0.0` or fails
`Release.Validate`), a reason other than `ReasonNone` of at most 64 bytes
(`MaxReasonBytes`), and a detail of at most 256 bytes; reason and detail must
be valid UTF-8. The reason is not checked against the reasons this build
names. A refusal has no decoder: both sides rebuild it from transport fields.
`Verify(pub, expectedHelloNonce)` checks the version, then that the nonce
equals the one the caller sent (`ErrInvalid` otherwise), then the signature, so
a refusal for another connection attempt does not verify.

A hub whose key sits behind a signing function builds a `Refusal` without
`NewRefusal`: it fills in the struct, calls `Validate`, signs `Canonical()`
under `canonical.DomainSupportRefusal` and sets `IdentitySignature`.
`Validate` applies the constructor's rules and returns `ErrUnsupported` or
`ErrInvalid`; a receiver may call it before `Verify`, which does not check
content.

The vectors `testdata/vectors/support_policy.json` and
`testdata/vectors/support_refusal.json` fix both encodings and signatures.

Version and capability data is a compatibility mechanism, never a source of
trust or authorization.

## Errors

`ErrInvalid` identifies a string or field that does not parse or validate.
`ErrUnsupported` identifies a layout version this build does not speak.
`ErrSignatureInvalid` identifies a signature that does not verify.
A refusal answering another hello nonce is `ErrInvalid`.
