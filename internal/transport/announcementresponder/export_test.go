package announcementresponder

// ErrHubHelloRepeated is errHubHelloRepeated, for the external test suite in
// this directory: the refusal of a second hello is asserted by identity, not by
// its text.
var ErrHubHelloRepeated = errHubHelloRepeated //nolint:gochecknoglobals // a test-only alias of the production sentinel
