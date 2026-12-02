package errorz

var (
	AuditSortInvalid = New("audit.sort_invalid", InvalidArgument, "the requested sort is not one this surface supports")

	// AuditPayloadHashInvalid: the stored payload does not hash to the
	// digest recorded beside it — the chain is broken at this row.
	AuditPayloadHashInvalid = New(
		"audit.payload_hash_invalid",
		InvalidArgument,
		"the audit payload hash does not match the payload",
	)
)
