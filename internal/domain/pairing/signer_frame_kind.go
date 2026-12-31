package pairing

// SignerFrameKind classifies one outbound frame. SignerFrameUnknown is the
// frame with no class; a frame that carries no kind at all is treated the
// same way.
//
// ENUM(unknown, hello, heartbeat, response, envelope, relay_accepted, error, directory_request, vault_lineage_request, vault_conflict_report, answer)
//
//go:generate go tool go-enum --values --noprefix --prefix SignerFrame
type SignerFrameKind string
