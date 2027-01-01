package transfer

// DraftReason names the rule a draft of a certificate above key epoch zero
// failed, in the order the node checks them; the first that fails decides:
//
//   - stored_other: the node stores a row of the account at the draft's key
//     epoch that is not its acceptance of the draft: another certificate, or
//     one it stored without accepting it;
//   - unknown_vault: the node holds no row of the draft's vault;
//   - version_not_yet: the draft's vault version is not final for the node
//     yet;
//   - version_off_chain: the node knows the version and it is off its chain
//     of the vault;
//   - version_left: the node holds a later final version of the vault than
//     the draft's;
//   - no_seat: the draft's version gives the node no seat;
//   - predecessor_not_yet: the certificate the draft names as its
//     predecessor is not a final certificate the node stores;
//   - no_share: the node holds no pending share of the account at the
//     draft's key epoch that the draft's change run produced;
//   - at_floor: the draft's key epoch is not above the greatest key epoch the
//     node accepted a certificate of;
//   - acceptance_limit: the account's count of acceptances reached
//     account.MaxAcceptancesPerCount;
//   - draft_invalid: the draft fails artifact.VerifySuccessorDraft against
//     its predecessor and the node's change run: the core's draft and
//     successor checks, the run's account, manifest, key epoch and version,
//     the node's chain, its own key attestation and its own public share.
//
// ENUM(stored_other, unknown_vault, version_not_yet, version_off_chain, version_left, no_seat, predecessor_not_yet, no_share, at_floor, acceptance_limit, draft_invalid)
//
//go:generate go tool go-enum --values
type DraftReason string

// Accepted is what the node's judgement of a draft came to: the rule it
// failed, or the node's acceptance of the draft as it stores it, the encoded
// signed acceptance byte for byte. Exactly one is set.
type Accepted struct {
	Refused    DraftReason
	Acceptance []byte
}
