package errorz

var (
	// PairingTokenMalformed: the token did not parse as an enrollment
	// token at all.
	PairingTokenMalformed = New(
		"pairing.token_malformed",
		InvalidArgument,
		"the pairing token is not a well-formed enrollment token",
	)

	// PairingTokenRefused: the token parsed but the Hub declined it.
	// Begin answers it 400 and confirm 422: on confirm the client held
	// a token the Hub had already disowned, which is a precondition on
	// the client's side, not a malformed request.
	PairingTokenRefused = New("pairing.token_refused", InvalidArgument, "the Hub refused the enrollment token")

	PairingExpired = New("pairing.expired", Precondition, "the enrollment window has closed")

	// PairingNotPending: confirm arrived with no pairing waiting for it.
	PairingNotPending = New("pairing.not_pending", Precondition, "no pairing is waiting for confirmation")

	// PairingAlreadyPending: a second begin while one pairing waits.
	PairingAlreadyPending = New("pairing.already_pending", Conflict, "a pairing is already waiting for confirmation")

	PairingAlreadyPaired = New("pairing.already_paired", Conflict, "this signer is already paired with a Hub")

	// PairingHubUnavailable: the Hub could not be reached at all.
	PairingHubUnavailable = New("pairing.hub_unavailable", Unavailable, "the Hub cannot be reached")

	// PairingHubRelayMismatch: the Hub answered over a relay address other
	// than the one the pairing token pinned.
	PairingHubRelayMismatch = New(
		"pairing.hub_relay_mismatch",
		Conflict,
		"the Hub answered from an unexpected relay address",
	)

	// PairingHubIdentityMismatch: the Hub's identity key is not the one
	// this signer pinned for it.
	PairingHubIdentityMismatch = New(
		"pairing.hub_identity_mismatch",
		Conflict,
		"the Hub presented an unexpected identity key",
	)

	// PairingHubKeyMismatch: the Hub does not recognize this signer's
	// identity key — it answered a hello from a party it never enrolled.
	PairingHubKeyMismatch = New(
		"pairing.hub_key_mismatch",
		Conflict,
		"the Hub does not recognize this signer's identity key",
	)

	// PairingIdentityRejected: the Hub examined this signer's identity
	// and refused it.
	PairingIdentityRejected = New("pairing.identity_rejected", Conflict, "the Hub rejected this signer's identity")
)
