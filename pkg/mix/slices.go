package mix

// SliceConvert returns a new slice with fn applied to each element of s.
func SliceConvert[X any, Y any](s []X, fn func(x X) Y) []Y {
	out := make([]Y, len(s))
	for i, v := range s {
		out[i] = fn(v)
	}

	return out
}

// SliceConvertWithError returns a new slice with fn applied to each element of s.
// Conversion stops at the first error and that error is returned.
func SliceConvertWithError[X any, Y any](s []X, fn func(x X) (Y, error)) ([]Y, error) {
	out := make([]Y, len(s))
	for i, v := range s {
		y, err := fn(v)
		if err != nil {
			return nil, err
		}
		out[i] = y
	}

	return out, nil
}

// Unique returns s with duplicate elements removed, preserving the order
// of first occurrence.
func Unique[S ~[]E, E comparable](s S) S {
	seen := make(map[E]struct{}, len(s))
	out := make(S, 0, len(s))

	for _, v := range s {
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}

	return out
}

// UniqueValues projects every element of s through projector and returns the distinct
// results in first-occurrence order — the first element producing a given key decides
// that key's position, and later ones are dropped rather than replacing it.
func UniqueValues[S ~[]E, E any, K comparable](s S, projector func(E) K) []K {
	seen := make(map[K]struct{}, len(s))
	out := make([]K, 0, len(s))

	for _, v := range s {
		key := projector(v)
		if _, ok := seen[key]; !ok {
			seen[key] = struct{}{}
			out = append(out, key)
		}
	}

	return out
}

// HasDuplicates reports whether s contains any duplicate elements.
func HasDuplicates[S ~[]E, E comparable](s S) bool {
	seen := make(map[E]struct{}, len(s))
	for _, v := range s {
		if _, exists := seen[v]; exists {
			return true
		}
		seen[v] = struct{}{}
	}

	return false
}

// SliceToMap returns a map keyed by fn(element), with each element as the value.
func SliceToMap[K comparable, V any](s []V, fn func(v V) K) map[K]V {
	out := make(map[K]V, len(s))
	for _, v := range s {
		out[fn(v)] = v
	}

	return out
}
