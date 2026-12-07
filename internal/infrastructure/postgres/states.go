package postgres

// stateNames renders a state filter as the text array the queries bind. The
// result is never nil, so an empty filter binds an empty array, not NULL.
func stateNames[S ~string](states []S) []string {
	names := make([]string, len(states))
	for index, state := range states {
		names[index] = string(state)
	}

	return names
}
