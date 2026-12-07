package errorz

// The transport renders no param today: the problem body is code, status and
// the sentinel's curated detail, nothing instance-specific. The keys exist so a
// boundary that later wants them (logs, a richer problem) has a typed slot
// instead of a message string to parse.

const (
	// ParamReason carries what varied between instances of one failure —
	// the specific rule a name broke, the specific step that timed out.
	ParamReason ParamKey = "reason"
)
