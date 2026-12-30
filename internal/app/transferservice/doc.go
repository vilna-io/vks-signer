// Package transferservice runs the node's side of transfers of an existing
// account's key to a later version of its vault, in the worker. Histories
// keeps the final certificates of accounts, held or not, that the node
// verified on its chain: the base a later transfer to this node of an
// account it holds no active row of starts from, the certificate among them
// the node would take as the account's state.
// Transfers admits a try of a transfer: one per account, with the node's
// role in it, counted against the node's account limit when no provisioning
// or active account row counts the account, and drops a try at the hub's
// abort that names it exactly. As a holder that keeps its seat it answers the try's
// manifest with its key attestation of origin carried: signed once, from the
// base's key and address and its own public share, and stored with the try,
// so every repeat is answered byte for byte. As one of a seat's issuers it
// answers a request for its part of a restore of the seat: a signed refusal,
// or its part of its own stored copy of the seat, decrypted with its own
// recovery key and sealed to the seat's holder in its own current final
// version. As a seat's new holder it answers the bundle of its try with a
// signed attestation: the share it rebuilt from a copy and parts it verified
// against its own facts, held sealed with the try, or why it could not.
// Beside a rebuilt share it stores, in the same unit, its key attestation
// of origin restored, which answers the try's next manifest and every
// repeat byte for byte; a refusal stores none, and nothing clears an
// attestation from a stored try. A share an acceptance attests is never
// replaced: a later try of its seat is answered with a key attestation of
// origin restored signed from it when the try's base records that share for
// the seat, and is share_attested otherwise; its self-test signs with it,
// and a bundle of that try stores the restore attestation alone when it
// rebuilds the same share and is share_attested otherwise. Switches takes a
// final certificate of a successor as the account's state: it verifies that
// the certificate continues one the history holds and carries the node's own
// acceptance, seals the node's share again under the certificate's key epoch,
// and in one unit retires the previous epoch and share, writes the new ones,
// closes the node's own transactions of the previous state and deletes the
// account's try and a new holder's attested share; a certificate it does not
// take goes to the history.
//
// The hub is not trusted, and nothing it says makes the node keep a
// certificate: the node keeps one only after it verified it against its own
// chain of the certificate's vault, and against the certificate it continues
// when the account's history holds that one, while it is a member of that
// vault, holds a seat in its own current final version and the vault is not
// marked as restored from a backup. A judgement against a frame is a
// transfer.Recorded answer, never an error; an error is the node's own
// failure, after which the same frame is handled again from the start.
//
// A certificate or a try is judged in one consistent read, outside any unit.
// The unit that stores it locks the vault row first and judges again on what
// it reads under the lock, so nothing is kept for a vault state that moved
// meanwhile. A unit takes its locks in one order: the vault row, the
// settings row, the account row, the account's try row, then the leaf rows
// of a try -- the self-test count, the cache of the node's own public
// shares, the self-tests and the account's restored share -- then the
// account's acceptance row, the account's count of acceptances, the rows
// of the account's state the switch writes, and the audit chain. Only the
// acceptance's unit takes the count: after it locks the acceptance row,
// when the node holds one, and before it raises that row.
// The admission reads the mark from
// the acceptance row without a lock: every writer raises it under the vault
// row lock, so the storing unit judges again on the mark as it stands.
// As a holder of a try's target version the node accepts the draft of the
// certificate that continues the account with the try: judged against its
// own try, the base its history holds and every share it stores of the
// other seats, signed outside any unit, and stored once per account and key
// epoch above its mark in a unit that judges again under the vault row, the
// try row, a new holder's restored share and the acceptance row, and takes
// the account's count of acceptances: at most
// account.MaxAcceptancesPerCount within account.AcceptanceCountLifetime. The
// acceptance detaches a new holder's restored share from its try, so that
// it outlives the try; nothing of the account's state is written. A unit
// that moves a self-test through its life locks that self-test's row
// alone. A kept holder's own public share is cached in a unit of its own as
// soon as it is read, so a try that ends meanwhile leaves it cached; the key
// attestation is signed outside any
// unit, and its unit locks the vault row and then the try row and judges the
// try, the node's standing and the base again before it stores. Of this
// package's units only the switch locks the account row: after the vault row,
// and the settings row when it may insert the row, and before the try row,
// FOR NO KEY UPDATE, the lock the account service's units take as well. A
// unit of the transaction service holds its transaction row and the audit
// chain when its audit event, filed under the account, takes a key share of
// the account row; FOR UPDATE would make that unit wait for the switch while
// the switch waits for its transaction row to close it. The unit
// of the transaction service that ends a signing attempt takes the account row
// FOR SHARE before its transaction row, so it waits for the switch holding
// nothing, and closes a transaction the switch left to its live attempt. The
// switch writes the account, epoch and share rows by updates that change no
// key, so a key share stays free throughout. The admission's unit reads the
// account row without a row lock: under the settings row lock, which a key
// generation holds while it inserts an account row, when no provisioning or
// active row counted the account in the first look, and without it otherwise.
// A row that appeared, or whose state moved, before that read is
// version_moved. A key generation that activates or fails a provisioning row
// after the read locks only the account row, so the unit does not see it; that
// is harmless: the stored try is the one the two units give when the admission
// commits first, and the count stays as it was, since a provisioning or active
// row counts the account and a failed one leaves it counted through its try.
//
// Kind: noun service.
package transferservice
