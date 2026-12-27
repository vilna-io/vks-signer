package backup

// Refusal names why the node takes no part in, or gives no answer to, a
// backup frame:
//
//   - unknown_vault: the node holds no vault version under the frame's hash;
//   - not_current_version: the frame names another version than the node's
//     current final one;
//   - no_seat: the node holds no seat in that version;
//   - not_member: the node gave up its seat in the vault;
//   - restored: the vault is marked restored from a backup;
//   - round_id_invalid: the round id is nil, not a UUIDv7 or not of the RFC
//     4122 variant;
//   - round_id_ahead: the round id's time lies more than MaxRoundIDLead
//     ahead of the node's clock;
//   - round_id_lower: the round id is not greater than the greatest round id
//     the node saw for the account;
//   - round_limit: the node already stores MaxUnconfirmedRounds attested
//     rounds of the account, version and certificate, older or newer than
//     its newest confirmed one;
//   - account_unknown: the node holds the account in another vault;
//   - certificate_missing: the node's own account has no active
//     certificate, or the frame carries none for a holder without the
//     account;
//   - certificate_invalid: the frame's account certificate did not verify;
//   - certificate_moved: the active certificate of the node's own account is
//     no longer the one the round started under;
//   - certificate_not_current: the frame carries an account certificate
//     other than the active one of the node's own account, or one the
//     node's switch of the account refused;
//   - key_set_refused: the recovery keys do not build a key set of the
//     version;
//   - replayed_key: a recovery key is older than, or conflicts with, the
//     newest one the node saw from its signer, or raises it too soon;
//   - own_key_mismatch: the key set's entry for this node is not the node's
//     own newest recovery key, or the node has none;
//   - no_start: the node holds no round the frame can continue;
//   - version_moved: the round's version is no longer the node's current
//     final version;
//   - nothing_verified: no copy of the round passed the node's verification;
//   - attestation_mismatch: the holders' attestations do not confirm the
//     round, or confirm another list of copies than the node attested;
//   - copies_missing: the node does not store every copy the confirmed list
//     names.
//
// ENUM(unknown_vault, not_current_version, no_seat, not_member, restored,
// RoundIDInvalid=round_id_invalid, RoundIDAhead=round_id_ahead,
// RoundIDLower=round_id_lower, round_limit, account_unknown,
// certificate_missing, certificate_invalid, certificate_moved,
// certificate_not_current, key_set_refused, replayed_key,
// own_key_mismatch, no_start, version_moved, nothing_verified,
// attestation_mismatch, copies_missing)
//
//go:generate go tool go-enum --values
type Refusal string

// Outcome is what the node answers a backup frame with: the signed artifact
// it sends, or the refusal that leaves the frame unanswered. A refused
// outcome carries no answer.
type Outcome struct {
	Answer  *Signed
	Refused bool
	Reason  Refusal
}
