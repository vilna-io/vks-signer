package pairing

// PolicyRecord is what recording a verified support policy did: stored it,
// kept the stored policy because it was issued at the same time or later
// (not_newer), or wrote nothing because no answer from that Hub is recorded
// yet to keep the policy beside (unanswered).
//
// ENUM(stored, not_newer, unanswered)
//
//go:generate go tool go-enum --values
type PolicyRecord string
