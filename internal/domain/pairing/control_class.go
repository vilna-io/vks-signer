package pairing

// ControlClass names one Hub control announcement. There is no "other"
// class: a frame this signer cannot classify is HubFrameUnknown, never a
// control. Each member
// names the wire case it decodes, so a reader holding a frame and a class never
// has to translate between two vocabularies for one announcement.
//
// ENUM(vault_invitation, account_manifest, activation_request, account_certificate, transaction_decision, signing_attempt, account_closed, vault_revision_notice, vault_lineage, own_decisions)
//
//go:generate go tool go-enum --values --noprefix --prefix Control
type ControlClass string
