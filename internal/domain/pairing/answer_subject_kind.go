package pairing

// AnswerSubjectKind names what one node answer is about: a vault version, a
// session of an account, a certificate, a transaction intent or an account.
// Each kind is one arm of the subject of the relay contract's SignerAnswer.
//
// ENUM(vault_version, attempt, certificate, intent, account)
//
//go:generate go tool go-enum --values
type AnswerSubjectKind string
