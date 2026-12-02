// Package fake_audit manufactures audit-chain event values shaped the way the
// storage schema demands: pure data constructors with no database, no
// testing.T and no dependency on any other factory.
// The identity signature is non-empty placeholder bytes, not a signature:
// a factory cannot hold key material, so a test that verifies the chain signs
// through the real audit service fixture. A panic here is a factory bug.
package fake_audit
