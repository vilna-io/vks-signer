package encode

import (
	"time"

	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/hubsupportservice"
)

// ToHubSupportResponse spells the Hub support read. A member the read does
// not have is left out, never sent as null or empty; capabilities are the
// exception the read already makes: announced and empty is an empty list.
func ToHubSupportResponse(value hubsupportservice.GetResp) *oas.HubSupportResponse {
	return &oas.HubSupportResponse{
		Item: oas.HubSupport{
			ReleaseVersion:    optReleaseVersion(value.ReleaseVersion),
			Capabilities:      capabilities(value.Capabilities),
			HubReleaseVersion: optReleaseVersion(value.HubReleaseVersion),
			State:             value.State,
			LatestRelease:     optReleaseVersion(value.LatestRelease),
			MinimumRelease:    optReleaseVersion(value.MinimumRelease),
			SupportedUntil:    optDateTime(value.SupportedUntil),
			UpdateRequired:    value.UpdateRequired,
			Reason:            optString(value.Reason),
			Detail:            optString(value.Detail),
			ObservedAt:        optDateTime(value.ObservedAt),
			Policy:            optHubSupportPolicy(value.Policy),
		},
	}
}

func capabilities(values []string) []oas.Capability {
	if values == nil {
		return nil
	}

	result := make([]oas.Capability, len(values))
	for i, value := range values {
		result[i] = oas.Capability(value)
	}

	return result
}

func optHubSupportPolicy(value *hubsupportservice.PolicyResp) oas.OptHubSupportPolicy {
	if value == nil {
		return oas.OptHubSupportPolicy{Value: oas.HubSupportPolicy{IssuedAt: time.Time{}, Lines: nil}, Set: false}
	}

	lines := make([]oas.HubSupportPolicyLine, len(value.Lines))
	for i, line := range value.Lines {
		lines[i] = oas.HubSupportPolicyLine{
			Line:             line.Line,
			ReleasedAt:       line.ReleasedAt,
			SupportedUntil:   optDateTime(line.SupportedUntil),
			LatestPatch:      line.LatestPatch,
			MinimumPatch:     optPositiveInt(line.MinimumPatch),
			MinimumPatchFrom: optDateTime(line.MinimumPatchFrom),
			Detail:           optString(line.Detail),
		}
	}

	return oas.NewOptHubSupportPolicy(oas.HubSupportPolicy{IssuedAt: value.IssuedAt, Lines: lines})
}
