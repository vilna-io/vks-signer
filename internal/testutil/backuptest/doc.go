// Package backuptest builds, at test time, the world a share backup test
// runs in: several in-process signer parties, each with its own library
// backend, its own custodian and keys; a vault they hold together; an account
// made by a real key generation and certified the way the product certifies
// one; a successor version of the vault; recovery key announcements; and what
// a node that took part stores about all of it.
//
// Nothing here is a stand-in. Every fingerprint is a real key's, every share
// comes out of a key generation run over an in-memory mesh between the
// parties' own backends, every signature is a custodian's, and the
// certificate passes vks-core's full verification. No key material is ever
// read from or written to a file of the repository.
//
// A party is one process's worth of signer: it owns one cbmpc.Backend, which
// holds that process's library gate. Parties never share a backend, because a
// ceremony's parties on one backend can end up waiting on each other inside a
// library call.
//
// The default shape is the one the product makes a new vault and a new
// account in: a first version that names seats (FirstVersionV2) and a
// certificate of the second layout, which carries each holder's key
// attestation and the vault's lineage (CertifiedAccount). FirstVersion and
// CertifiedAccountV1 make the shape an earlier build made, for tests whose
// subject is data such a build left; the two combine as a node meets them,
// a second-layout certificate under a first-layout first version included.
//
// Besides a node that holds a vault and its account (StoreNode) and its later
// final versions (StoreFinalSuccessor), the package stores the other states
// of a first version and of a newcomer's proposal the product reaches: an
// undecided invitation (StoreInvited), the managers' acceptance with no
// account made on it (StoreAccepted), their rejection (StoreRejected), an
// invitation whose window closed undecided (StoreExpired), and a newcomer's
// proposal its managers have not decided (StoreJoining). These store the
// node's identity and the vault's rows alone: no account, no share, no
// certificate. GiveUpSeat records that a stored node gave its seat up, with
// the holders the removing version removed, while its chain still seats it,
// as a final version one deeper than its own that removes it does;
// StoreConflict records a conflicting final version as the node records it.
//
// A stored node has rows only where these builders say. Tables a production
// node also has rows in stay empty, and a test that counts or reads them
// seeds them itself: audit_events (no event is appended), ceremony_attempts
// (no key generation or activation attempt is recorded), hub_pairing (the
// node is paired with no hub), vault_invitations of a kept holder (its
// successors carry no invitation), and vault_known_participants of origin
// accepted_proposal for a kept holder.
//
// Nothing in the package takes a database of its own: every builder writes
// into the one a test hands it, so a test holds exactly the databases it asks
// pgtest for. The builders take a pgtest.Setup, which a test's *testing.T and
// a *pgtest.Build both are, and stamp what they make on its clock
// (pgtest.Now), so a build back-dated with pgtest.Backdated makes artifacts
// and rows as old as its clock. The windows of an account manifest and of a
// vault version are the longest the node admits, so a state built once stays
// open for the whole run.
//
// A certified node, a holder or a newcomer of a vault with its account, can
// be built once per test binary (CertifiedNode) and reopened for every test
// that asks for its variant: the node's database is a sealed template a test
// gets a copy of (pgtest.CloneOf), each party's master key file is copied into
// the test's own temporary directory, and its custodians, backend, identity
// store and lineages are the test's own. The build keeps what a test copies
// (KeptParty, KeptAccount): canonical bytes, an identity bundle, key file
// paths and, for a holder whose node the build did not store, its share as
// its own custodian sealed it. No plaintext share outlives its build or its
// test: a test gets each share by unsealing it, the stored node's from its
// row, and zeroes it when it ends. Two tests of one variant hold the same
// identities, vault and account, and share no memory and no file
// (RequireApart). A test whose subject is a builder's own steps declares
// pgtest.RealPath, so it is refused a built node instead of silently getting
// one in place of the ceremony it tests.
package backuptest
