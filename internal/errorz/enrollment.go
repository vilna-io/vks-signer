package errorz

// EnrollmentTokenInvalid describes a refused enrollment token in the public
// error vocabulary. InvalidArgument matches the token-refusal classification.
var EnrollmentTokenInvalid = New(
	"enrollment.token_invalid",
	InvalidArgument,
	"the Hub refused the enrollment token",
)
