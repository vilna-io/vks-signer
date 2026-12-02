// Package fake_vault manufactures valid vault values for tests: pure data
// constructors with no database, no testing.T and no dependency on any other
// factory. Every field with a validity rule is
// built through the domain's or the artifact's own constructor, so the factory
// cannot silently produce a value the real model would have rejected; a panic
// here is a factory bug, never something a caller recovers from.
package fake_vault
