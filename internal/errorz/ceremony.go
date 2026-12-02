package errorz

// Ceremony errors classify relay protocol failures and native execution outcomes.
var (
	// CeremonyStaleAttempt: the attempt a response or refusal names is not
	// the live one -- superseded, closed, or minted for a later round.
	CeremonyStaleAttempt = New("ceremony.stale_attempt", Conflict, "the ceremony attempt is stale")

	// CeremonyExpired: an attempt's window elapsed.
	CeremonyExpired = New("ceremony.expired", Precondition, "the ceremony window has elapsed")

	// CeremonyEnvelopeReplay: a relay envelope id was already accepted.
	CeremonyEnvelopeReplay = New("ceremony.envelope_replay", Conflict, "the relay envelope was already accepted")

	// CeremonyInvalidEnvelope: a relay envelope did not decode or its signed
	// header contradicts the attempt it claims to belong to.
	CeremonyInvalidEnvelope = New("ceremony.invalid_envelope", InvalidArgument, "the relay envelope did not decode")

	// CeremonyNativeStateLost: the attempt's native computation is gone --
	// aborted, or ended by a failure the Hub may mint a replacement under.
	CeremonyNativeStateLost = New("ceremony.native_state_lost", Conflict, "the attempt's native state is gone")

	// CeremonyPublicKeyMismatch: a peer's key, or key material this party
	// was handed, does not reproduce the fingerprint or ceremony it should.
	CeremonyPublicKeyMismatch = New("ceremony.public_key_mismatch", Conflict, "public keys disagree")

	// CeremonyAttestationInvalid: an attestation's signature does not verify.
	CeremonyAttestationInvalid = New("ceremony.attestation_invalid", InvalidArgument, "the attestation is invalid")

	// CeremonyIdentityMismatch means a presented identity differs from the one
	// pinned or expected by this signer. It is process-terminal on a relay session.
	CeremonyIdentityMismatch = New(
		"ceremony.identity_mismatch", Conflict, "the presented identity does not match the expected one",
	)

	// CeremonyUnsupportedProtocol: the peer speaks a protocol version or
	// backend this build does not implement. Process-terminal on the relay
	// session, the same as CeremonyIdentityMismatch.
	CeremonyUnsupportedProtocol = New(
		"ceremony.unsupported_protocol", Precondition, "the peer speaks an unsupported protocol version",
	)

	// CeremonyAborted: a live attempt ended before it could finish -- the
	// process shut down, the context was cancelled, or a peer never
	// answered within the bound this signer holds it to.
	CeremonyAborted = New("ceremony.aborted", Conflict, "the ceremony attempt was aborted")
)
