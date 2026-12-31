package ids

// StrictlyAscending reports whether every signer id in list is greater, by
// its bytes, than the one before it: the one order a signer list from the hub
// may come in. A list that names one id twice is not. An empty list and a list
// of one are.
//
// It only checks: a list in another order is refused, never sorted into this
// one, because its order is part of what the hub said.
func StrictlyAscending(list []SignerID) bool {
	for index := 1; index < len(list); index++ {
		if list[index-1].Compare(list[index]) >= 0 {
			return false
		}
	}

	return true
}
