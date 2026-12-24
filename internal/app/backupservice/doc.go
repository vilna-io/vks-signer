// Package backupservice runs the node's side of share backups. It issues the
// node's recovery key for every vault it holds a seat in, seals the private
// key under the node's master key and signs the announcement of it, so the
// announcement can be handed to the hub.
//
// The hub is not trusted, and nothing it says makes the node issue a key: the
// node issues one only for a vault whose current final version, as the node
// itself stored it, seats the node, while it still holds that seat and the
// vault is not marked as restored from a backup.
//
// Every library, custody and identity call runs outside any transaction. A
// unit that stores what they produced locks the vault row first and judges
// again on what it reads under the lock, so a pass that runs twice at once
// stores one key, and the other pass's key is discarded.
//
// Kind: noun service.
package backupservice
