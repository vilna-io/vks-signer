package backup

import "errors"

// ErrInvalidResult reports stored bytes DecodeResult will not read as a
// round's result: they are not the encoding EncodeResult writes.
var ErrInvalidResult = errors.New("the bytes are not a backup round result")

// ErrVaultJoining reports that nothing was recorded for a vault this node is
// still joining, or one it holds no row of: the node holds no final version
// of it yet, and a key, an announcement or an account recorded for it would
// keep its eviction from deleting it.
var ErrVaultJoining = errors.New("the vault has no final version for this node yet")

// ErrLowerIssue reports that a recovery key announcement was not recorded:
// its issue is lower than the one the node holds from the same signer in the
// vault, which stays.
var ErrLowerIssue = errors.New("the announcement's issue is lower than the one recorded")

// ErrAccountInAnotherVault reports that nothing was recorded for an account
// under a vault: the node's backup record of the account names another
// vault, or, for a round, there is no record of the account.
var ErrAccountInAnotherVault = errors.New("the account's backup record is not under this vault")

// ErrRoundNotInState reports that a stored round was not moved forward: the
// node holds no such round, or the round is not in the state the move starts
// from (a started round is attested, an attested round is confirmed, and a
// round never moves back or skips a state).
var ErrRoundNotInState = errors.New("the backup round is not in the state the move starts from")

// ErrUndecodableKey reports a stored recovery key row that was read and does
// not decode. The read itself succeeded, so the failure is the row's and not
// the database's.
var ErrUndecodableKey = errors.New("a stored recovery key does not decode")
