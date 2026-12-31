package vault

// AtRiskReason says what an account would lose if a proposed version of its
// vault became final:
//
//   - signing: the holders the proposal keeps could no longer sign it.
//
// ENUM(signing)
//
//go:generate go tool go-enum --values
type AtRiskReason string
