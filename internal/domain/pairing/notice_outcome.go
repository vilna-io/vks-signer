package pairing

// NoticeOutcome is where the Hub says a proposed vault version stands. It is
// the Hub's statement and evidence of nothing: only the signed decisions a
// notice carries count, once the receiver has verified them.
//
// Unknown is what a notice with no outcome, or with an outcome a later
// contract added, decodes to: such a notice stays decodable, and the reaction
// to it acts on nothing.
//
// ENUM(accepted_by_all, rejected, expired_incomplete, client_stopped, proposed, unknown)
//
//go:generate go tool go-enum --values --noprefix --prefix NoticeOutcome
type NoticeOutcome string
