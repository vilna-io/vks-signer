# artifacts

Canonical manifests, vault versions and their lineage, attestations,
certificates, transaction records, enrollment, hello bodies and append-only
audit events. Encoding belongs to [canonical](../canonical/README.md); no
transport DTO defines signed bytes.

## Bindings

A vault binds participants and their identity/encryption fingerprints to an
access rule and invitation window. Labels, roles, suite and address format
are not vault identity. Participant encoding sorts a copy by SignerID;
validation also requires the input roster to be sorted.

A seat is the stable name of a position in the vault's access rule, and the
name a share of the vault's key is bound to. It outlives the signer holding
it, so a seat can change holder while every account's shares stay bound to the
same names. A seat is `urn:vks:seat:` followed by the canonical lowercase form
of a non-nil UUID; `ValidateSeat` refuses every other spelling, including a
signer's name (`PartyName`, `urn:vks:signer:<id>`).

The signing library names a participant by its holder: `PartyName(SignerID)`.
The leaves of an account's access structure are the party names of the
holders of the version the account's state stands on; the tree's shape is that
version's rule by seats. A holder that keeps its seat keeps its party name
across versions; a new holder of a seat has a party name of its own. The
library returns only the caller's own public share, so another seat's recorded
public share is that holder's signed claim, and no check relies on it except
that a successor's share is new at every seat, which a hostile holder can only
fail.

A vault manifest is one version of the vault. It stores the seat of each
participant and the version's place in the vault's history: `Sequence`,
`PreviousVaultHash` and `Change`. A `created` version is sequence 0 and names
no predecessor. A `replacement` version is a later sequence and names its
predecessor's hash. Within a version no two participants hold one seat, every
identity and encryption fingerprint differs from every other, of either kind,
and the access rule lists members in signer-ID order. A vault's history holds
at most `MaxLineageLength` (64) versions.

`SeatRule` expresses the access rule by seats. Two versions that differ only in
who holds which seat have equal seat rules; moving a seat between required and
optional, or changing the threshold, changes the rule. `SeatRule.Authorizes`
accepts a set of seats that contains every required seat and enough distinct
optional seats; a rule that would authorize the empty set authorizes nothing.
`HolderOf` returns the participant on a seat.

`CheckSuccessor(current, proposed)` decides what the two manifests alone can
decide about a replacement. It reads no clock and no stored state, and returns
a `*SuccessorError` naming the first condition that fails, in this order:

- `manifest_invalid`: either manifest fails `Validate`.
- `not_next`: the proposed manifest is not a replacement of the same vault,
  one sequence deeper, naming the current manifest's hash.
- `shape_changed`: the participant count, the set of seats or the seat rule
  differs.
- `holder_not_fresh`: a seat's holder is neither the unchanged current holder
  (same signer ID and both fingerprints) nor a newcomer whose signer ID and
  fingerprints, of either kind, belong to no current participant.
- `quorum_lost`: the kept holders alone do not satisfy the access rule, or as
  many seats change as the smallest signing set has members, or more.
- `no_change`: no seat changes holder.
- `window_too_long`: the acceptance window exceeds `RevisionMaxWindowMs`
  (30 days).

The caller still checks that the current manifest is its own current, final
version; that no newcomer's signer ID or fingerprint appears in any version it
has ever seen, except a holder proposed again for the same seat after a sibling
proposal that did not complete; that it keeps its own seat and, as a newcomer,
is named exactly once with its own signer ID and fingerprints; that the
proposal was created at most `RevisionMaxFutureSkewMs` (5 minutes) ahead of its
clock and its window has not expired; any conflict it recorded for the vault;
and that at most one acceptance is live for each previous version.

A `LineageEntry` is one vault version with the signed decisions that made it
final. Every entry, the first included, carries exactly one accepted decision
per participant, ascending by signer ID, each with the identity key that
signed it; `VerifyVaultDecision` checks that key against the fingerprint the
version records before the signature counts. `VerifyAcceptances` and
`VerifyVaultDecision` do not validate the manifest or its place in a lineage;
use `VerifyLineage` to trust a version. `DecodeLineageEntry` refuses a
decision without an acceptance, an unsorted list and a signer deciding twice.

`VerifyLineage` runs four parts in order and returns the first failure as a
`*LineageError` naming the part and the entry:

- continuity: 1 to 64 valid entries; the first is a created version, and every
  later one is a version of the same vault whose sequence is its index and
  which names the previous entry's hash;
- acceptances: every version, the first included, is accepted, under verified
  signatures, by each of its own participants;
- invariants: every version passes `CheckSuccessor` against the one before;
- freshness: a holder a version puts on a seat, other than that seat's
  unchanged holder, has a signer ID and fingerprints that no earlier version
  names, so a former participant never returns, on its own seat or another.

A verified lineage does not authenticate its first entry. Anyone can build a
consistent chain from invented participants and sign every acceptance of it,
so the caller anchors the first entry against a version or vault hash it
trusts. Every prefix of a valid lineage also verifies, so a lineage does not
prove that it is complete: the caller compares the last entry with the current
version it knows. Decision times are the participants' own signed claims and
are not judged. The successor conditions, including `MinSigningSetSize` and
`RevisionMaxWindowMs`, are part of the lineage format; they cannot change
without a new vault manifest version and a new version of every artifact that
carries a lineage.

An account manifest binds AccountID, VaultHash, address format, suite, key
epoch and window, and starts one session of the account: the key generation at
key epoch 0, or a change of access at a later key epoch. It is identified by
its hash; at most one manifest becomes final per account and key epoch. The
address format fixes the family and the network set; the suite must be the one
that format requires. The manifest names no library build: the scheme and the
curve follow from the suite, and an incompatible library protocol is a new
suite. An account is one key and one address format, not one network.

Key attestations and activation records bind account, exact account-manifest
hash, key epoch and their own attempt. Activation challenges require a valid
suite key and 32-byte nonce; activation attempts and challenge hashes cannot be
reused. Transaction intents add chain and nonempty kind; the family validates
the closed action set. Approvals bind intent identity/hash before a signing
attempt exists. Results bind the signing attempt and exact raw bytes/hash; they
are immutable outputs, not approvals. Audit events can name a vault, an
account, both or neither; VerifyChain checks the local append-only signed hash
chain offline.

## Certificates

AccountCertificate embeds both manifests and their exact hashes. Acceptances
are outside Canonical() so its hash exists before the first acceptance;
EncodeFile and DecodeAccountCertificateFile carry the full acceptance container,
which has its own version number, `CertificateFileVersion`.

A certificate also carries the previous certificate's hash, the vault lineage,
whose last entry is the embedded vault manifest, and one key attestation per
participant. `DKGAttemptID` names the attempt every key attestation shares:
the key generation for a new key, the change of access that moved the key to
this vault version otherwise. The first certificate of an account is at key epoch 0 and
names no previous certificate; every later one is at a key epoch above 0 and
names one.

A `KeyAttestation` is a seat holder's signed statement about the account key:
account, account manifest, key epoch, attempt, public key, address, the seat
its share is bound to, its own public share, the library session id of the run
that produced the share and, above key epoch 0, the base certificate the run
started from. It names no suite: the own public share is encoded by the key
profile of the account manifest's suite (`keyprofile.Profile.ValidatePublicShare`),
and `KeyAttestation.Verify` takes that profile. The library session id is the
32-byte value the signing library returns for the run; every holder of one run
reports the same. The base certificate hash is empty exactly at key epoch 0.
`AgreeOnKeyAttestations` compares the fields that describe one key and one
run, the library session id included, and leaves out those that differ
between holders.

An attested own public share is that holder's signed claim, which Verify does
not check. Before signing its acceptance of any certificate, each holder
compares the own public share the certificate records for its seat with the
share it holds, matched to its pending run by the certificate's
`DKGAttemptID`. No check compares another seat's recorded share with anything,
and no check relies on one: the signing library returns only the caller's own
public share. Equal library session ids across the holders and the activation
test of every minimal quorum tie the shares to one sharing of the key.

VerifyDraft runs checks 1–13 and 16–20, and Verify runs all 20 in number
order. Neither stops at the first failure. Both take the caller's chain.Set.
Missing address families fail with chain.ErrFamilyAbsent, never skip
verification. Nil records yield named failures, not panics.

1. certificate version and vault structure.
2. embedded vault hash.
3. account structure and account/vault/epoch linkage.
4. embedded account-manifest hash.
5. key attestation account/manifest/epoch/attempt bindings.
6. suite-specific public-key shape.
7. address derivation through the caller-provided chain.Set.
8. one key attestation per participant.
9. key attestation identity fingerprints and signatures, under the key
   profile of the account manifest's suite.
10. agreement between the key attestations, including the library session id,
    and the certificate.
11. authorized activation quorums and unique attempts/challenges.
12. coverage of every minimal quorum.
13. activation signatures under the account key.
14. one acceptance per participant.
15. acceptance signatures naming this exact certificate hash.
16. the lineage is continuous from its first version, and its last version is
    the embedded vault manifest.
17. every version of the lineage was accepted by all its participants.
18. every version of the lineage is a valid successor of the one before.
19. no version of the lineage brings back a former participant or one of its
    keys.
20. each key attestation names its holder's seat, every seat is named once,
    and every key attestation names the previous certificate.

Check 9 compares each key attestation's identity key with the fingerprint the
vault version records before verifying the signature. Checks 11 and 15 verify
activation and acceptance signatures under the identity keys the key
attestations present. Checks 17 to 19 fail when the lineage is not continuous.

| Check | Refuses |
| --- | --- |
| 1 | a certificate version other than `AccountCertificateVersion`, or an embedded vault manifest that fails `Validate` |
| 2 | a malformed vault hash, or one that is not the embedded vault manifest's |
| 3 | a nil account id, an invalid account manifest, or one naming another account, key epoch or vault |
| 4 | a malformed account manifest hash, or one that is not the embedded account manifest's |
| 5 | a nil `DKGAttemptID`, or a key attestation bound to another account, account manifest, key epoch or attempt |
| 6 | a public key that is not well formed for the account's suite |
| 7 | an address the caller's chain family does not derive from the public key, or a family the set does not carry |
| 8 | a missing, repeated or outside key attestation |
| 9 | a key attestation whose identity key has another fingerprint than the vault records, whose public key or own public share the suite's key profile refuses, or whose signature does not verify |
| 10 | key attestations that disagree, including on the library session id, or that name another public key, address or bindings than the certificate |
| 11 | an unauthorized activation quorum; activation attestations that do not name its members exactly once, bind another account, account manifest, key epoch, challenge or quorum, or do not verify; attestations of one test on different attempts; an activation attempt or challenge used by two tests; or an activation attempt equal to the certificate's `DKGAttemptID` |
| 12 | a minimal quorum without an activation test |
| 13 | an activation signature that does not verify under the account key |
| 14 | a missing, repeated or outside acceptance |
| 15 | an acceptance of another certificate, account, manifest or epoch, or one that does not verify under its signer's key attestation identity key |
| 16 | a lineage that is not continuous, or whose last version is not the embedded vault manifest |
| 17 | a lineage version not accepted by every one of its participants |
| 18 | a lineage version that is not a valid successor of the one before |
| 19 | a lineage version that brings back a former participant or one of its keys |
| 20 | a seat without exactly one key attestation by its holder; a previous certificate hash present at key epoch 0 or absent at a later epoch; a malformed previous certificate hash; or a key attestation's base certificate hash other than the previous certificate hash |

Completeness and signature/agreement checks are separate: empty sets must not
pass vacuously. An internally consistent key/address replacement must still be
compared with participant attestations. Verification proves internal
consistency, not that the roster exists or that identities belong to real
operators. A fabricated roster with valid fabricated signatures verifies.
Compare the address format, address and certificate hash with trusted local
state out of band; Core has no network, directory or custody state to do this.

A certificate names its predecessor by hash only. `VerifySuccessor(prev, next,
set)` compares the two files and reports six checks, each evaluated on its
own: both certificates verify; next names prev's hash; the account ID, public
key, address, address format and suite are unchanged; the key epoch
increases; prev's lineage is a proper prefix of next's, compared by version
hash; and the own public share of every seat of next's vault version differs
from the one prev's key attestation of that seat records. A seat prev does not
have fails the last check; seats are stable across versions. The prefix check
refuses a successor from a sibling history and a successor at the
predecessor's own version. That the attestation of a seat is by the seat's
holder is check 20 of `Verify`.

A successor has no acceptances until its holders sign them, so it cannot pass
`VerifySuccessor` while they still decide. `VerifySuccessorDraft(prev, next,
set)` is the check for that stage: a holder runs it before signing its
acceptance. It reports seven checks. The first two replace "both certificates
verify": prev passes Verify, and next passes VerifyDraft. The other five are
the relation checks of `VerifySuccessor`, under the same names and in the same
order. It does not read next's acceptances, so passing it does not make next
final: check the certificate that replaces its predecessor with
`VerifySuccessor`.

A successor carries a new sharing of the same key, so no seat keeps its own
public share. Own public shares are each holder's own signed claim: each
holder, before signing its acceptance of any certificate, compares the own
public share the certificate records for its seat with the share it holds,
matched to its pending run by the certificate's `DKGAttemptID`. No check
compares the other seats' shares with a run's public-share map. Two different
successors of one predecessor, on sibling vault versions, can each pass;
choosing between them is the caller's decision. One certificate, or one pair,
does not prove that the key is the one generated when the account was created,
that it is the latest state of the account, that no other final vault version
of the same depth exists, or that removed participants have lost their shares.

A `CertificateStored` is a node's signed statement that it verified the final
certificate `CertificateHash` of `AccountID` at `KeyEpoch`, the certificate
with every holder's acceptance, and stored it. Its six fields are the version,
the signer ID, the account ID, the key epoch, the certificate hash and the
time; the identity signature stands over them under
`VKS_CERTIFICATE_STORED_V1`. The node signs it only after `VerifySuccessor`,
or `Verify` for a first certificate or a base certificate it receives as a new
holder, passed on the final certificate and the certificate file is durably
stored. It claims nothing about a share: its only use is to tell the hub not
to send that certificate to the node again, and it is never evidence of a key
or of a version. A reader checks that the signer is the one it expects,
verifies the statement under that signer's identity key and compares the
account, key epoch and certificate hash with a certificate it holds as final;
a draft and its final certificate share one hash, so only a final one counts.
A replay repeats a true fact and changes nothing.

## Enrollment, decoding and errors

Enrollment binds protocol version, signer/relay IDs, challenge, both public
keys and time. Signer hello binds the paired relay, its nonce, signer-issued
durable session generation, the signer's release and its capabilities, sorted
ascending by byte order and unique. Relay hello binds the intended signer,
identity key, nonce, time, the relay's release and the support status it tells
the signer: state, latest release, deadline, whether an update is required,
reason and detail. The relay does not issue signer generations. Releases,
capabilities and support status are compatibility signals, never
authorization.

A signer whose key sits behind a signing function builds a hello body without
`NewSignerHelloBody` or `NewHubHelloBody`: it fills in the struct, calls
`Validate`, signs `Canonical()` under `canonical.DomainSignerHello` or
`canonical.DomainHubHello`, and sets `IdentitySignature`. `Validate` applies
the constructor's rules and returns `ErrUnsupported` or `ErrInvalid`; a
receiver may call it before `Verify`, which checks only the version, the
protocol and the signature.

These formats carry their version number as their first field: vault and account
manifests, vault and certificate acceptances, certificate stored statements,
activation challenges and
attestations, key attestations, account certificates and their container,
transaction intents, approvals and results, enrollment challenges, audit events
and both hello bodies. This build supports one version of each. Decoders refuse
any other number with `ErrUnsupported`, and so does every `Validate` or `Verify`
of these formats, except `AccountCertificate.Verify`, which returns no error:
there check 1 fails. `VerifyChain` refuses a chain with an audit event of
another version as `ErrSignatureInvalid`, like every chain failure, and keeps
the event's `ErrUnsupported`. Enrollment and both hello bodies also carry the
signer protocol version, and only signer protocol 1 is supported. Lineage
entries and activation tests have no version number of their own: they exist
only inside a certificate and change only with it. Strict positional decoders
reject truncation, nonminimal prefixes, repeated framing errors and tails.
Preserve canonical bodies, signatures and raw results exactly; returned bytes
are owned copies. Clock-based freshness belongs to the caller.

Use errors.Is with ErrInvalid (shape/content), ErrUnsupported
(version/profile), ErrSignatureInvalid (signature/attestation/audit chain) and
ErrIntentInvalid (transaction intent). A function that verifies a signature
under a supplied identity key checks that key against the fingerprint a vault
version records first: a well-formed key with another fingerprint is
ErrSignatureInvalid and a malformed key is ErrInvalid. `SuccessorError` is
ErrInvalid and also keeps the cause of a manifest that fails validation, so a
manifest of an unsupported version is ErrUnsupported as well. Owning vectors
reproduce exact bytes, hashes, signatures and round trips; the vectors package
checks catalog coverage in both directions.
