package errorz

var (
	// StorageFailure: the database refused, disappeared or returned
	// something this service could not interpret as a row. Internal: the
	// client did nothing wrong and can do nothing about it.
	StorageFailure = New("storage.failure", Internal, "persistent storage failed")

	// BackendFailure is the answer for everything the service could not
	// classify. Its detail says nothing, deliberately: an unclassified
	// failure is exactly where a cause chain would leak a secret into a
	// response.
	BackendFailure = New("backend.failure", Internal, "internal error")
)
