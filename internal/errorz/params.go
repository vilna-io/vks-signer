package errorz

// ParamKey names a runtime parameter an error can carry beside its code.
// The transport renders none of them today: the problem body is code, status
// and the sentinel's curated detail, nothing instance-specific. They exist
// so a boundary that later wants them (logs, a richer problem) has a typed
// slot instead of a message string to parse.
type ParamKey string

const (
	// ParamReason carries what varied between instances of one failure —
	// the specific rule a name broke, the specific step that timed out.
	ParamReason ParamKey = "reason"
)
