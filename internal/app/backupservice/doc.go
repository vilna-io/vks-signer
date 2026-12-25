// Package backupservice runs the node's side of share backups in the worker.
// Keys issues the node's recovery key for every vault it holds a seat in,
// seals the private key under the node's master key and hands out the signed
// announcements. Rounds takes part in the backup rounds a hub runs: Start
// publishes the node's encrypted, signed copy of its own share, Verify checks
// the holders' copies and attests those that pass, and Confirm confirms a
// round from every holder's attestation and only then deletes the older
// copies it replaces. Nothing here decrypts a copy: restoring a seat's share
// from the copies is the transfer service's (transferservice).
//
// The hub is not trusted, and nothing it says makes the node issue a key or
// take part: the node acts only under its own current final version of the
// vault, as it stored it, while it holds its seat and the vault is not marked
// as restored from a backup, and it builds every round's recovery key set
// itself from announcements it verified. A judgement against a frame is a
// backup.Refusal, never an error; an error is the node's own failure, after
// which the same frame is handled again from the start.
//
// Every library, custody and identity call runs outside any transaction,
// after a first judgement in one consistent read. A unit that stores what
// they produced locks the vault row first and judges again on what it reads
// under the lock, so work done for a state that moved meanwhile is discarded
// and two runs at once store one result.
//
// Kind: noun service.
package backupservice
