# artifacts

Canonical manifests, vault versions and their lineage, attestations,
certificates, recovery keys, share backups, restore artifacts, transaction
records, enrollment, hello bodies and append-only audit events. Encoding belongs
to [canonical](../canonical/README.md); no transport DTO defines signed bytes.

## Bindings

A vault binds participants and their identity/encryption fingerprints to an access
rule and invitation window. Labels, roles, protocol and address format are not
vault identity. Participant encoding sorts a copy by SignerID; validation also
requires the input roster to be sorted.

A seat is the name a share of the vault's key is bound to. It outlives the
signer holding it, so a seat can change holder while every account's shares
stay bound to the same names. A seat is `urn:vks:seat:` or `urn:vks:signer:`
followed by the canonical lowercase form of a non-nil UUID; `ValidateSeat`
refuses every other spelling. Layout 1 of the vault manifest stores no seat and
derives each one from the signer ID (`PartyName`, the `urn:vks:signer:` form).
Layout 2 stores the seat of each participant and places the version in the
vault's history: `Sequence`, `PreviousVaultHash` and `Change`. A `created`
version is sequence 0, names no predecessor and uses only `urn:vks:seat:`
seats. A `replacement` version is a later sequence that names its
predecessor's hash; it may keep the `urn:vks:signer:` seats of a vault that
began in layout 1, all of them together. A version never mixes the two forms.
In layout 2, every identity and encryption fingerprint of the version differs
from every other, of either kind, and the access rule lists members in signer-ID
order. Layout 1 keeps its own rules, so existing vaults stay valid. A vault's
history holds at most `MaxLineageLength` (64) versions.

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
- `not_next`: the proposed manifest is not a layout-2 replacement of the same
  vault, one sequence deeper, naming the current manifest's hash.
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

The current manifest may be layout 1; its successor keeps the derived seats.
The caller still checks that the current manifest is its own current, final
version; that no newcomer's signer ID or fingerprint appears in any version it
has ever seen, except a holder proposed again for the same seat after a sibling
proposal that did not complete; that it keeps its own seat and, as a newcomer,
is named exactly once with its own signer ID and fingerprints; that the
proposal was created at most `RevisionMaxFutureSkewMs` (5 minutes) ahead of its
clock and its window has not expired; any conflict it recorded for the vault
and whether its own share was restored from a backup; and that at most one
acceptance is live for each previous version.

A `LineageEntry` is one vault version with the signed decisions that made it
final. A layout-2 entry carries exactly one accepted decision per participant,
ascending by signer ID, each with the identity key that signed it;
`VerifyVaultDecision` checks that key against the fingerprint the version
records before the signature counts. A layout-1 entry can only be the first
and carries no decisions. `VerifyAcceptances` and `VerifyVaultDecision` do not
validate the manifest or its place in a lineage; use `VerifyLineage` to trust a
version. `DecodeLineageEntry` refuses a missing acceptance,
an unsorted list and a signer deciding twice.

`VerifyLineage` runs four parts in order and returns the first failure as a
`*LineageError` naming the part and the entry:

- continuity: 1 to 64 valid entries; the first is a layout-1 manifest or a
  layout-2 created version, and every later one is a layout-2 version of the
  same vault whose sequence is its index and which names the previous entry's
  hash;
- acceptances: every layout-2 version is accepted, under verified signatures,
  by each of its own participants;
- invariants: every version passes `CheckSuccessor` against the one before;
- freshness: a holder a version puts on a seat, other than that seat's
  unchanged holder, has a signer ID and fingerprints that no earlier version
  names, so a former participant never returns, on its own seat or another.

A verified lineage does not authenticate its first entry. Anyone can build a
consistent chain from invented participants, and a layout-1 first entry
carries no acceptances at all, so the caller anchors the first entry against a
version or vault hash it trusts. Every prefix of a valid lineage also verifies,
so a lineage does not prove that it is complete: the caller compares the last
entry with the current version it knows. Decision times are the participants'
own signed claims and are not judged. The successor conditions, including
`MinSigningSetSize` and `RevisionMaxWindowMs`, are part of this lineage layout;
they cannot change without a new vault manifest layout and a new layout of
every artifact that carries a lineage.

An account binds AccountID, VaultHash, address format, protocol, key epoch and
window. AccountID provides uniqueness; there is no invitation nonce. Format/suite/
curve/scheme must agree. An account is one key and one address format, not one network.

DKG and activation bind account, exact manifest hash, epoch and their own attempt.
Activation challenges require a valid suite key and 32-byte nonce; activation
attempts and challenge hashes cannot be reused. Transaction intents add chain
and nonempty kind; the family validates the closed action set. Approvals bind
intent identity/hash before a signing attempt exists. Results bind the signing
attempt and exact raw bytes/hash; they are immutable outputs, not approvals.
Audit events can name a vault, an account, both or neither; VerifyChain checks
the local append-only signed hash chain offline.

## Certificates

AccountCertificate embeds both manifests and their exact hashes. Acceptances are
outside Canonical() so its hash exists before the first acceptance; EncodeFile
and DecodeAccountCertificateFile carry the full acceptance container, which is
layout 1 for both certificate layouts.

A layout-1 certificate carries DKG attestations and embeds a layout-1 vault
manifest. A layout-2 certificate embeds a vault manifest of either layout and
adds the previous certificate's hash, the vault lineage, whose last entry is
the embedded manifest, and one key attestation per participant in place of the
DKG attestations. `DKGAttemptID` names the attempt every key attestation
shares. The first certificate of an account is at key epoch 0 and names no
previous certificate; a later one is at a later epoch and names one.

A `KeyAttestation` is a seat holder's signed statement about the account key:
account, account manifest, key epoch, attempt, public key, address, the seat
its share is bound to, its own public share and the share's origin. The own
public share is a 33-byte SEC1 compressed secp256k1 point, so key attestations,
and with them layout-2 certificates, exist only for accounts whose suite is on
secp256k1; `Verify` refuses another curve
with `ErrUnsupported`. The origin is `dkg` (the share came from the key
generation and no base certificate is named), `carried` (the holder keeps the
share it held under the base certificate) or `restored` (the holder obtained
its seat's share anew for the base certificate's key).
`AgreeOnKeyAttestations` compares the fields that describe one key and leaves
out those that differ between holders. An attested own public share is that
holder's signed claim, which Verify does not check. Before accepting a layout-2
certificate, a participant compares its own seat's attested own public share
with the share it holds, and each other seat's with every copy of that seat it
already stores and, when the certificate continues a layout-2 certificate, with
the share that certificate records for the seat (`VerifySuccessor` makes the
latter comparison). Where it stores no copy of a seat and no earlier
certificate records a share for it, as in an account's first certificate, there
is nothing to compare with: that own public share stays its holder's signed
claim, and neither a verified copy nor a confirmed backup round shows that the
seat can be restored to the account's key.

For layout 1, VerifyDraft runs checks 1–13 and Verify runs all 15. For layout
2, VerifyDraft runs checks 1–13 and 16–20, and Verify runs all 20 in number
order. Neither stops at the first failure. Both take the caller's chain.Set.
Missing address families fail with chain.ErrFamilyAbsent, never skip
verification. Nil records yield named failures, not panics.

1. certificate version and vault structure.
2. embedded vault hash.
3. account structure and account/vault/epoch linkage.
4. embedded account-manifest hash.
5. DKG account/manifest/epoch/attempt bindings.
6. suite-specific public-key shape.
7. address derivation through the caller-provided chain.Set.
8. complete participant attestation set.
9. attestation identity fingerprints and signatures.
10. agreement between attestations and certificate.
11. authorized activation quorums and unique attempts/challenges.
12. coverage of every minimal quorum.
13. activation signatures under the account key.
14. complete participant acceptance set.
15. acceptance signatures naming this exact certificate hash.
16. the lineage is continuous from its first version, and its last version is
    the embedded vault manifest.
17. every layout-2 version of the lineage was accepted by all its participants.
18. every version of the lineage is a valid successor of the one before.
19. no version of the lineage brings back a former participant or one of its
    keys.
20. each key attestation names its holder's seat, every seat is named once,
    and the origins agree with the key epoch and the previous certificate.

In layout 2, check 1 also refuses DKG attestations, and checks 5, 8, 9 and 10
read the key attestations instead. Check 9 compares each key attestation's identity key with
the fingerprint the vault version records before verifying the signature.
Checks 11 and 15 verify activation and acceptance signatures under the identity
keys the key attestations present. Checks 17 to 19 fail when the lineage is not
continuous.

Completeness and signature/agreement checks are separate: empty sets must not
pass vacuously. An internally consistent key/address replacement must still be
compared with participant attestations. Verification proves internal consistency,
not that the roster exists or that identities belong to real operators. A
fabricated roster with valid fabricated signatures verifies. Compare the address
format, address and certificate hash with trusted local state out of band; Core
has no network, directory or custody state to do this.

A certificate names its predecessor by hash only. `VerifySuccessor(prev, next,
set)` compares the two files and reports seven checks, each evaluated on its
own: both certificates verify and next is layout 2; next names prev's hash; the
account ID, public key, address, address format and protocol are unchanged;
the key epoch increases; prev's lineage is a proper prefix of next's, compared
by version hash, where a layout-1 predecessor's lineage is its own vault
version; each seat's key attestation is by the seat's holder and is `carried`
when that holder also held the seat in prev and `restored` otherwise; and each
seat's own public share is unchanged. The prefix check refuses a successor from
a sibling history and a successor at the predecessor's own version.

A successor has no acceptances until its holders sign them, so it cannot pass
`VerifySuccessor` while they still decide. `VerifySuccessorDraft(prev, next,
set)` is the check for that stage: a holder runs it before signing its
acceptance. It reports eight checks. The first two replace "both certificates
verify": prev passes Verify, and next passes VerifyDraft and is layout 2. The
other six are the relation checks of `VerifySuccessor`, under the same names
and in the same order. It does not read next's acceptances, so passing it does
not make next final: check the certificate that replaces its predecessor with
`VerifySuccessor`.

Own public shares are each holder's own signed claim. VerifySuccessor checks
only that a seat's share stays the same between the two certificates; with a
layout-1 predecessor there is nothing to compare and the check passes. Two
different successors of one predecessor, on sibling vault versions, can each
pass; choosing between them is the caller's decision. One certificate, or one
pair, does not prove that the key is the one generated when the account was
created, that it is the latest state of the account, that no other final vault
version of the same depth exists, or that removed participants have lost their
shares.

## Recovery keys, backups and restore

A `RecoveryKey` is a seat holder's signed announcement of the public key that
backups of its shares in one vault are encrypted to. Issues start at 1;
`HeldIssues` lists, strictly ascending, at most `MaxHeldRecoveryIssues` (64)
issues whose private keys the holder still has, and the announced `Issue` is
the last of them. `NewRecoveryKeySet(version, keys)` builds the set of one
vault version: exactly one key per participant, each naming the vault, paired
with an identity key whose fingerprint the version records for the signer and
verified under it, and no two with the same public key. Entries are sorted by
seat, so one version and one set of keys give one hash. The set's hash covers
layout 1, the vault ID, the vault hash and each entry's seat, signer ID, issue
and public key. Only a set returned by `NewRecoveryKeySet` has been checked.
It does not judge freshness: a replayed announcement of an older issue
passes, and refusing it is the caller's job.

A `ShareBackup` is a seat holder's signed, encrypted copy of its share of one
account's key, made in a backup round named by `RoundID`. Its ciphertext is
encrypted to a recovery key set and bound to the label `BackupLabel` derives
from, in this order, the vault ID, account ID, seat, vault hash and key set
hash, rendered as `sha256:<64 hex>`. `ShareBackup.Hash` uses its own domain, so
a backup's hash is never the digest its signature covers. A
`BackupAttestation` is a holder's signed list of the copies of one round it
received and verified, one per seat, ascending by seat. Its signature asserts
that the holder checked each copy with `CheckBackupForRound` against a round it
checked itself, verified each ciphertext with the encryption scheme against the
key set and the copy's label, compared each copy's own public share (its own
seat's with the share it holds, another seat's with every copy of that seat it
already stores, while `CheckBackupForRound` compares a layout-2 certificate's
record itself), and still holds the recovery key issue the set names for its
own seat. Core cannot check these. Where the holder stores no copy of a seat
and the certificate records no share for it, there was nothing to compare
with, and the attestation does not show that the seat can be restored to the
account's key.

`NewRecoveryKeySet`, `NewShareBackup`, `BackupLabel`, `ConfirmBackupRound` and
`CheckBackupForRound` work on whatever vault version and key set they are
given. A holder taking part in the round a copy belongs to passes only its own
current accepted version of the vault and a key set it built itself from
announcements it verified, never a version or key set received with the
request; otherwise whoever sends the request chooses who can decrypt the
backup. A new holder checking the copy it is about to restore with
`CheckBackupForRound` passes instead the vault version the copy names, taken
from its own verified lineage and never one handed over with the bundle, and
the key set hash the copy names. It did not build that key set, so the check
then shows only that the copy was made for that version by that seat's holder
at the time.

`ConfirmBackupRound` holds when every participant of the version, and no one
else, signed an attestation under the identity key its fingerprint names, for
the same vault, version hash, account, round and key set hash, listing only the
version's seats and exactly the same copies. It returns that list. A confirmed
round is not a complete one: the list may leave seats out, and which seats must
have a copy before the vault counts as restorable is the caller's decision. The
listed hashes are the holders' signed claims; the caller relies on a listed
copy only once it holds a copy with that hash that passed
`CheckBackupForRound`.

`CheckBackupForRound(b, pub, version, cert, roundID, keySetHash)` checks one
received copy: its signer holds its seat in the round's version, signed it
under the identity key that version records, and names the round's vault,
version hash, round and key set; and the account certificate names the copy's
account and vault and gives the seat to the same signer. A layout-2 certificate
must record an own public share for the seat equal to the copy's, and the
function compares the two itself; another layout is `ErrUnsupported`. The
copy's own public share is its holder's signed claim. A holder compares its own
seat's own public share with the share it holds; for another seat, the caller
compares the copy's with every copy of that seat it already stores, and
verifies the ciphertext against it with the encryption scheme. Where the caller
stores no copy of the seat and the certificate records no share for it, as with
a layout-1 certificate before the first stored copy, there is nothing to
compare with: the own public share then stays its holder's signed claim, and
neither a verified copy nor a confirmed round shows that the seat can be
restored to the account's key. The result
holds only for a certificate the caller verified and chose: which certificate
is current, its verification and its place on the account's chain stay with
the caller.

A `ShareRestorePart` is an issuer's signed answer to a request to help restore
a seat: its decryption part of the seat's backup, sealed so that only the
seat's new holder can open it, or a refusal. A restore continues an existing
certificate, so restore parts and restore attestations name a key epoch of at
least 1; an account's first certificate is at epoch 0. The issuer evaluates the refusal
conditions in this order, before decrypting anything, and the first that holds
gives the code:

- `version_not_current`: the request's account manifest does not name the hash
  of the issuer's current final version, or the account is not of that
  version's vault.
- `no_seat`: the issuer holds no seat in that version.
- `holder_unchanged`: the requested seat's holder is the one the base
  certificate names for it.
- `holder_not_eligible`: the version has no such seat, or its holder appears
  in the issuer's chain of versions on another seat or non-contiguously, or the
  issuer has seen it removed.
- `copy_unknown`: the issuer holds no verified copy of that seat of that
  account.
- `copy_mismatch`: the requested backup hash names none of the issuer's copies
  of that seat, or the label derived from the request differs from the copy's.
- `not_a_leaf`: the issuer no longer holds the recovery key issue named for its
  own seat in the copy's key set.

Core fixes these names and their meaning; the conditions read the issuer's own
state, so the issuer evaluates them. `NewShareRestorePart` takes the issuer's
current accepted version, never one received with the request. It derives the
recipient as the holder of the seat in that version and seals only to a key
whose fingerprint is that holder's recorded encryption fingerprint. The
envelope is sealed with `envelope.SealRestorePart`; its header carries the
part's account, account manifest hash, key epoch and attempt, the account's
suite, the issuer as sender, the derived recipient, round and sequence 0, the
part's creation time and the request's deadline. `Verify` refuses a header
with a nil message ID, whose account, manifest, epoch, attempt, parties,
counters or creation time differ from the part's, whose suite is unknown or
whose deadline is not after its creation; it does not open the envelope. A header of another layout or
signer protocol is `ErrUnsupported`, in `Verify` and in the decoder. `Open` opens the envelope with
`envelope.OpenRestorePart`, so a round message never opens as a restore part.

A `ShareRestoreAttestation` is the new holder's signed statement that its share
is restored, with the restored own public share, or why not:
`parts_inconsistent` (the parts fail `CheckParts` or do not decrypt the
backup), `backup_invalid` (the backup does not verify or is not the one the
restore names) or `certificate_invalid` (the base certificate does not verify,
or the restored share is not the one it records for the seat). Before
attesting a restored share, the new holder checks the copy it is about to
restore with `CheckBackupForRound` and the base certificate, passing the vault
version the copy names, taken from its own verified lineage and never one
handed over with the bundle, and the key set hash the copy names. It did not
build that key set, so the check shows only that the copy was made for that
version by that seat's holder at the time. After decrypting, it compares the
restored share's public part with the one the base certificate records (layout
2) or the copy's own public share (layout 1).

`RestoreContext.CheckParts(version, parts, issuerKeys)` checks a bundle of parts
against the new holder's current final version: the version is valid, of the
context's vault, has the context's vault hash and gives the context's seat to
the recipient. Every part comes from a different issuer holding another seat of
that version, verifies under the identity key that version records for the
issuer, is not a refusal, and names the same vault, account, account manifest,
key epoch, seat, attempt, backup and recipient as the context. It returns the
parts keyed by the issuer's seat, the leaf each part belongs to. It neither
opens the parts nor decides whether they are enough to decrypt the backup. The
caller chooses the context from the request it verified, confirms that the
named account manifest belongs to the version the context's vault hash names,
and handles expiry and message IDs.

Recovery public keys, backup ciphertexts, share public parts and decryption
parts are opaque bounded bytes here: Core checks their length, not their form.
Whoever encrypts, verifies or decrypts with the encryption scheme checks them.
Own public shares are the exception: Core checks that each is a compressed
point on secp256k1.

## Enrollment, decoding and errors

Enrollment binds protocol version, signer/relay IDs, challenge, both public keys
and time. Signer hello binds the paired relay, its nonce, signer-issued durable
session generation, the signer's release and its capabilities, sorted ascending
by byte order and unique. Relay hello binds the intended signer, identity key,
nonce, time, the relay's release and the support status it tells the signer:
state, latest release, deadline, whether an update is required, reason and
detail. The relay does not issue signer generations. Releases, capabilities and
support status are compatibility signals, never authorization.

A signer whose key sits behind a signing function builds a hello body without
`NewSignerHelloBody` or `NewHubHelloBody`: it fills in the struct, calls
`Validate`, signs `Canonical()` under `canonical.DomainSignerHello` or
`canonical.DomainHubHello`, and sets `IdentitySignature`. `Validate` applies
the constructor's rules and returns `ErrUnsupported` or `ErrInvalid`; a
receiver may call it before `Verify`, which checks only layout, protocol and
signature.

Each signed format has a list of supported layouts. A decoder or `Verify`
refuses any other layout. Hello bodies are layout 2; vault manifests and
account certificates have layouts 1 and 2; every other artifact and the
certificate container are layout 1. A lineage entry has no layout number of its
own: it exists only inside a layout-2 certificate and changes only with it. A format gains a second layout as a
separate file with its own vectors, and that file is removed when the layout
stops being supported. Only signer protocol 2 is supported. Strict positional
decoders reject truncation, nonminimal prefixes, repeated framing errors and
tails. A decoder picks the layout by its number; there is no fallback to
another layout. Preserve canonical bodies, signatures and raw results exactly;
returned bytes are owned copies. Clock-based freshness belongs to the caller.

Use errors.Is with ErrInvalid (shape/content), ErrUnsupported (layout/profile),
ErrSignatureInvalid (signature/attestation/audit chain) and ErrIntentInvalid
(transaction intent). A function that verifies a signature under a supplied
identity key checks that key against the fingerprint a vault version records
first: a well-formed key with another fingerprint is ErrSignatureInvalid and a
malformed key is ErrInvalid.
`SuccessorError` is ErrInvalid and also keeps the cause of a manifest that
fails validation, so an unknown layout is ErrUnsupported as well. Owning vectors reproduce exact bytes, hashes, signatures
and round trips; the vectors package checks catalog coverage in both directions.
