package pairing

// ControlClass names one Hub control announcement. The set is closed by the V1
// contract; there is no "other" class, because a frame this signer cannot
// classify is an unknown required frame and closes the session. Each member
// names the wire case it decodes, so a reader holding a frame and a class never
// has to translate between two vocabularies for one announcement.
//
// ENUM(vault_invitation, account_manifest, activation_request, account_certificate, transaction_decision, signing_attempt, account_closed)
//
//go:generate go tool go-enum --values --noprefix --prefix Control
type ControlClass string
