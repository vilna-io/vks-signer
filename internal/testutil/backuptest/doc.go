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
// Nothing in the package takes a database of its own: StoreNode and
// StoreFinalSuccessor write into the one a test hands them, so a test holds
// exactly the databases it asks pgtest for.
package backuptest
