package pairing

// SignerFrameKind classifies one outbound frame. SignerFrameUnknown is the
// frame with no class; a frame that carries no kind at all is treated the
// same way.
//
// Recovery_key_announcement, share_backup and backup_attestation carry one
// signed artifact of the node's share backups in SignerFrame.Artifact: the
// announcement of its recovery key, its own copy of a round, and its
// attestation of a round's copies. Share_restore_part and
// share_restore_attestation carry one signed artifact of a restore of a
// seat there: the node's part as an issuer, or its signed refusal, and its
// attestation as the seat's new holder. Backup_inventory carries the node's
// unsigned list of the copies it holds of one account in
// SignerFrame.Inventory.
//
// ENUM(unknown, hello, heartbeat, response, envelope, relay_accepted, error, directory_request, vault_lineage_request, vault_conflict_report, recovery_key_announcement, share_backup, backup_attestation, share_restore_part, share_restore_attestation, backup_inventory)
//
//go:generate go tool go-enum --values --noprefix --prefix SignerFrame
type SignerFrameKind string
