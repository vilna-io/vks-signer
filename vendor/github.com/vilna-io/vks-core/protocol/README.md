# protocol

Typed values for `Suite`, `Curve`, `Scheme`, `Family`, `AddressFormat`,
`IntentKind` and `SignerProtocolVersion`.

## Vocabulary

`formats` is the authoritative mapping for `FamilyOf`, `SuiteOf` and
`NamespaceOf`. `FamilyOfChainGID` resolves only a CAIP-2 namespace; family
`Networks(format)` determines whether a particular reference is supported.
`CurveOf`, `SchemeOf` and `FamiliesOn` provide suite/curve relationships.

Wire spellings are exact lowercase strings, including `-testnet` suffixes.
P2WSH formats have no single-key suite: a script address cannot be derived from
one account key. Unknown mappings return `(value, false)`, not an error.

`IntentKind` validates nonemptiness only. Each family owns its closed action set
and exposes it through `Actions()`. A declared suite is not proof of implemented
backend support.

A suite names the signing library's protocol, and an account manifest names
its suite and no library build: an incompatible library protocol gets a new
suite identifier, and a rebuild of the library for one suite changes no
artifact's hash.

Only `SignerProtocolV1 = 1` is supported, and `SupportsSignerProtocol` is the
one check for it. This uint64 transport/application version is signed in
enrollment and both hello bodies and carried by envelopes; it is independent of
each artifact's own version number. Every operation of signer protocol 1 is
implied by the protocol number; the capabilities a signer announces name the
network families it serves.
