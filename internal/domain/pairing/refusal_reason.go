package pairing

// RefusalReason says why this node will not take a subject. The set is
// closed: the relay contract refuses a value it does not define.
//
//   - not_participant: the node holds no seat the subject needs, or does not
//     know the subject.
//   - no_share: the node holds no share of the account state the subject
//     needs.
//   - account_limit: taking the subject would exceed the node's limit of
//     accounts.
//   - check_failed: the subject did not pass the node's checks.
//   - version_left: the subject is under a vault version the node has left
//     for a later final one.
//   - attempt_failed: the node's run of the session ended without a result;
//     a new run is needed.
//
// ENUM(not_participant, no_share, account_limit, check_failed, version_left, attempt_failed)
//
//go:generate go tool go-enum --values
type RefusalReason string
