// Package fake_account manufactures valid account values for tests: pure data
// constructors with no database, no testing.T and no dependency on any other
// factory. The manifest is validated inside the
// factory and the row is adopted through the domain's own constructor, so a
// panic here is a factory bug, never something a caller recovers from.
package fake_account
