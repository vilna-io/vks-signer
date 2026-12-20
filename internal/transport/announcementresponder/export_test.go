package announcementresponder

// ErrHubHelloRepeated is errHubHelloRepeated, for the external test suite in
// this directory: the refusal of a second hello is asserted by identity, not by
// its text.
var ErrHubHelloRepeated = errHubHelloRepeated

// ErrUpdateRequiredInSession is errUpdateRequiredInSession, for the same suite:
// a refusal inside an established session is asserted by identity.
var ErrUpdateRequiredInSession = errUpdateRequiredInSession
