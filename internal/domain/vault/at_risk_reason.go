package vault

// AtRiskReason says what an account would lose if a proposed version of its
// vault became final:
//
//   - signing: the holders the proposal keeps could no longer sign it;
//   - restorability: a seat whose holder the proposal changes could no
//     longer be restored from a copy the node holds.
//
// ENUM(signing, restorability)
//
//go:generate go tool go-enum --values
type AtRiskReason string
