package errorz

// The transport renders one param: the reason a revocation or a removal
// record was refused, as the problem's detail, and only after checking it
// against the closed set of reasons the contract names. Every other problem
// body is code, status and the sentinel's curated detail, nothing
// instance-specific; the keys exist so a boundary that later wants more
// (logs, a richer problem) has a typed slot instead of a message string to
// parse.

const (
	// ParamReason carries what varied between instances of one failure —
	// the specific rule a name broke, the specific step that timed out, the
	// specific condition a revocation or a removal record failed.
	ParamReason ParamKey = "reason"
)
