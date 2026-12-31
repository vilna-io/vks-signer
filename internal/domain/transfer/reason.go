package transfer

// Reason names the rule a change manifest failed, in the order JudgeChange
// checks them; the first that fails decides:
//
//   - frame_mismatch: the frame's key epoch or account id differs from the
//     manifest's;
//   - quorum_not_ascending: T is empty, longer than MaxQuorumSize, or not
//     strictly ascending by signer id bytes;
//   - manifest_invalid: the manifest is longer than
//     MaxManifestCanonicalBytes, does not validate, names a key epoch the
//     node cannot store, declares a window longer than MaxManifestWindowMs,
//     was created more than MaxManifestFutureSkewMs ahead of the node's
//     clock, or the attempt's deadline lies past the manifest's expiry;
//   - suite_unsupported: the node does not run the manifest's suite;
//   - attempt_reused: the node holds a run under the attempt id for another
//     request;
//   - expired: the attempt's deadline or the manifest's expiry has passed;
//   - version_not_yet: the manifest's version is not final for the node yet;
//   - version_left: the node holds a later final version than the manifest's;
//   - version_off_chain: the manifest's version is not on the node's chain;
//   - no_seat: the node holds no seat in the manifest's version;
//   - base_not_yet: the node does not hold the final certificate at the base
//     key epoch;
//   - base_moved: that certificate is not the latest final the node holds of
//     the account;
//   - account_changed: the manifest changes the base's account id, address
//     format or suite;
//   - version_not_later: the base's version is not a final version of the
//     node's chain below the manifest's version;
//   - quorum_invalid: a member of T holds no seat in the base's version or in
//     the manifest's version, or T does not satisfy the base version's rule;
//   - no_share: the node stays and holds no active share at the base key
//     epoch;
//   - proof_invalid: a proof of a spent key epoch did not verify when the
//     node verified it, or two have one signer;
//   - epoch_refused: the key epoch is not above the floor, or more than
//     EpochWindow above it;
//   - run_limit: the account's run count reached account.MaxRunsPerCount;
//   - over_limit: the node is new to the account, holds it in no
//     provisioning or active row, and its account count reached its limit.
//
// ENUM(frame_mismatch, quorum_not_ascending, manifest_invalid, suite_unsupported, attempt_reused, expired, version_not_yet, version_left, version_off_chain, no_seat, base_not_yet, base_moved, account_changed, version_not_later, quorum_invalid, no_share, proof_invalid, epoch_refused, run_limit, over_limit)
//
//go:generate go tool go-enum --values
type Reason string
