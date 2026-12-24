package errorz

var (
	// InvitationNotFound: no invitation carries the addressed identifier. A
	// vault this signer is only joining is no invitation of its own, and an
	// invitation whose version is gone is not found either.
	InvitationNotFound = New("invitation.not_found", NotFound, "no such invitation")

	// InvitationNotPending: the invitation is decided already.
	InvitationNotPending = New(
		"invitation.not_pending",
		Conflict,
		"the invitation no longer waits for a decision",
	)

	// InvitationExpired: the version's deadline passed before the decision.
	InvitationExpired = New("invitation.expired", Precondition, "the invitation's deadline has passed")

	// InvitationWithdrawn: the version can no longer become this signer's
	// version.
	InvitationWithdrawn = New(
		"invitation.withdrawn",
		Conflict,
		"the version can no longer become this signer's version",
	)

	// InvitationSiblingLive: this signer already holds a live acceptance or a
	// removal record for another version that replaces the same previous
	// version.
	InvitationSiblingLive = New(
		"invitation.sibling_live",
		Conflict,
		"another version replacing the same previous version is accepted by this signer",
	)

	// InvitationMarksMissing: a confirmation the managers must give before
	// this decision is missing or does not match the invitation.
	InvitationMarksMissing = New(
		"invitation.marks_missing",
		Precondition,
		"a required confirmation is missing or does not match the invitation",
	)

	// InvitationAccountsUnconfirmed: the at-risk hash the managers confirmed
	// is not the hash of the accounts at risk the node computes when it
	// commits the acceptance.
	InvitationAccountsUnconfirmed = New(
		"invitation.accounts_unconfirmed",
		Precondition,
		"the confirmed hash is not the hash of the accounts at risk; read the invitation again",
	)

	// InvitationRevocationNotAllowed: the acceptance cannot be revoked in the
	// invitation's present state.
	InvitationRevocationNotAllowed = New(
		"invitation.revocation_not_allowed",
		Precondition,
		"the acceptance cannot be revoked now",
	)
)
