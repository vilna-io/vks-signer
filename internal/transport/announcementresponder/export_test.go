package announcementresponder

// PolicyFetchRunning reports whether a support policy fetch is in flight, for
// a test that must start the next handshake only after the last fetch ended:
// a handshake while one runs starts none, by design.
func (s *Supervisor) PolicyFetchRunning() bool {
	s.policy.mu.Lock()
	defer s.policy.mu.Unlock()

	return s.policy.running
}
