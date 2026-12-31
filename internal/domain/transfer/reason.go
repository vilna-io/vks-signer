package transfer

// Reason is the node's own word for why it refused a transfer frame or left
// it unanswered. It is the vocabulary of log lines and error-frame texts.
//
// Six reasons are silent, answered with no frame because the node cannot
// judge the frame yet and the hub sends it again: base_not_yet (the node holds
// no base the transfer starts from, or the manifest names a base key epoch
// above the node's base at which the node holds no certificate of the
// account), version_not_yet (the target version is not final for the node
// yet), not_matched (a draft matches no try of the node), try_not_yet (a
// self-test names a try the node has not stored yet), share_not_yet (a
// self-test reaches a new holder that holds no share for the try yet) and
// predecessor_not_yet (the node holds no certificate of the state a
// successor draft starts from). One more is silent because the node is busy:
// self_test_busy (a self-test of the try is live, or the node already runs
// as many self-tests as it may at once). One more is silent because the hub
// spent a budget of the node's: self_test_too_soon (the hub sent more
// self-test requests than the node admits within an interval). Every other
// reason is an error frame naming the attempt.
//
//   - expired: the manifest's window or the request's deadline has passed;
//   - manifest_invalid: the manifest does not validate, or names a version
//     of another vault;
//   - version_not_current: the target version is not the node's current
//     final version;
//   - no_seat: the node holds no seat in the target version;
//   - version_not_later: the target version is not later on the node's chain
//     than the base certificate's;
//   - epoch_refused: the key epoch is outside the epochs the node admits;
//   - base_epoch_mismatch: the manifest's base key epoch is below the base
//     the node takes, or one at which the node holds a certificate of the
//     account it does not take as the account's state;
//   - over_limit: the node holds as many accounts as it may;
//   - no_settings: the node has no settings row to count accounts against;
//   - attempt_reused: the attempt id is stored for another account;
//   - version_moved: the target version moved between the judgement and the
//     unit that stores;
//   - try_gone: the try was deleted before the unit that stores;
//   - account_changed: the manifest changes the base's account id, address
//     format or protocol;
//   - attempt_mismatch: the challenge names another attempt than the frame;
//   - deadline_missing: the request carries no deadline;
//   - holder_mismatch: the node holds the seat's signer id under other key
//     fingerprints, or another seat, in the try's base version;
//   - base_moved: the account the self-test would run on is no longer the
//     try's base;
//   - challenge_invalid: the challenge does not validate or names another
//     public key than the base's;
//   - quorum_invalid: the quorum is not a minimal quorum of the target
//     version that contains the node;
//   - quorum_used: the try already holds a self-test for the quorum under
//     another attempt;
//   - self_test_limit: the node ran as many self-tests of the account as it
//     may within the count's life;
//   - proof_invalid: a proof of a spent key epoch does not decode, names
//     another account, is signed by no holder of the target version, repeats
//     a holder or does not verify;
//   - certificate_conflict: the node holds or accepted another certificate of
//     the account at the certificate's key epoch, or holds an account row or
//     an acceptance of the account in another vault, address format or
//     suite;
//   - certificate_invalid: a successor draft or a final certificate does not
//     decode or does not verify against the node's own records;
//   - share_mismatch: the node's share is not the one the certificate names
//     for its seat;
//   - share_attested: the share the node attested for the account is not the
//     one the try's base records for its seat;
//   - no_key_attestation: the try holds no key attestation of the node;
//   - acceptance_limit: the node signed as many acceptances of the account
//     as it may within the count's life (account.MaxAcceptancesPerCount).
//
// ENUM(expired, manifest_invalid, base_not_yet, version_not_yet,
// version_not_current, no_seat, version_not_later, epoch_refused,
// base_epoch_mismatch, over_limit, no_settings, attempt_reused,
// version_moved, not_matched, try_gone, account_changed, try_not_yet,
// share_not_yet, self_test_busy, self_test_too_soon, attempt_mismatch,
// deadline_missing, holder_mismatch, base_moved, challenge_invalid,
// quorum_invalid, quorum_used, self_test_limit, proof_invalid,
// predecessor_not_yet, certificate_conflict, certificate_invalid,
// share_mismatch, share_attested, no_key_attestation, acceptance_limit)
//
//go:generate go tool go-enum --values
type Reason string
