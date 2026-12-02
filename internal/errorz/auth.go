package errorz

var (
	AuthUnauthorized  = New("auth.unauthorized", Unauthenticated, "authentication required")
	AuthForbidden     = New("auth.forbidden", Forbidden, "this session cannot perform this operation")
	AuthStateConflict = New("auth.state_conflict", Conflict, "the authentication state changed")
	AuthPolicyInvalid = New(
		"auth.policy_invalid",
		Precondition,
		"the authentication policy does not allow this operation",
	)
	AuthPasswordInvalid = New(
		"auth.password_invalid",
		Precondition,
		"the new password must differ from the temporary password",
	)
	UserLoginConflict  = New("user.login_conflict", Conflict, "this login is already in use")
	UserNotFound       = New("user.not_found", NotFound, "no such user")
	UserStateInvalid   = New("user.state_invalid", Conflict, "the user state does not allow this operation")
	UserOwnerProtected = New(
		"user.owner_protected",
		Precondition,
		"the owner cannot be changed through this operation",
	)
)
