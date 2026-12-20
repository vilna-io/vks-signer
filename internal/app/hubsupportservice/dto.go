package hubsupportservice

import "time"

// The states the read reports. Supported and update_available are what an
// admission said; update_required is a refusal; unknown is both "the Hub has
// not answered yet" and an admission whose state this build does not name.
const (
	StateSupported       = "supported"
	StateUpdateAvailable = "update_available"
	StateUpdateRequired  = "update_required"
	StateUnknown         = "unknown"
)

// GetResp is the Hub support read. Every member a reader may not have is
// spelled by its zero value: the empty string, the zero time, a nil slice or
// a nil Policy. Capabilities is non-nil, possibly empty, once a hello
// announced them.
type GetResp struct {
	ReleaseVersion    string
	Capabilities      []string
	HubReleaseVersion string
	State             string
	LatestRelease     string
	MinimumRelease    string
	SupportedUntil    time.Time
	UpdateRequired    bool
	Reason            string
	Detail            string
	ObservedAt        time.Time
	Policy            *PolicyResp
}

// PolicyResp is the latest verified support policy, decoded for reading.
type PolicyResp struct {
	IssuedAt time.Time
	Lines    []PolicyLineResp
}

// PolicyLineResp is one minor line of a policy. MinimumPatch is zero, and
// MinimumPatchFrom the zero time, when the line has no minimum; SupportedUntil
// is the zero time while no end is announced.
type PolicyLineResp struct {
	Line             string
	ReleasedAt       time.Time
	SupportedUntil   time.Time
	LatestPatch      int
	MinimumPatch     int
	MinimumPatchFrom time.Time
	Detail           string
}
