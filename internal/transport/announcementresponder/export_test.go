package announcementresponder

// ErrHubHelloRepeated is errHubHelloRepeated, for the external test suite in
// this directory: the refusal of a second hello is asserted by identity, not by
// its text.
var ErrHubHelloRepeated = errHubHelloRepeated

// ErrUpdateRequiredInSession is errUpdateRequiredInSession, for the same suite:
// a refusal inside an established session is asserted by identity.
var ErrUpdateRequiredInSession = errUpdateRequiredInSession

// PolicyFetchRunning reports whether a support policy fetch is in flight, for
// a test that must start the next handshake only after the last fetch ended:
// a handshake while one runs starts none, by design.
func (s *Supervisor) PolicyFetchRunning() bool {
	s.policy.mu.Lock()
	defer s.policy.mu.Unlock()

	return s.policy.running
}
