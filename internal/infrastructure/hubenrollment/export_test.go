package hubenrollment

import "time"

// NewWithExchangeBudget is the test-only constructor seam.
//
// The exchange budget is five seconds in the product, and a test that drove
// the timeout path at that budget would add five seconds to every run. This
// file is compiled only under `go test`, so the knob exists for the tests and
// for nothing that ships (the addendum's pre-step cleanup (d)).
func NewWithExchangeBudget(budget time.Duration) *Client {
	return clientWithBudget(budget)
}
