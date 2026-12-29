package backuptest

import (
	"cmp"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// RequireMintedSince fails t unless account was certified at or after start,
// on the millisecond the certificate carries: a test that ran the ceremony
// itself, and did not get an account a build made before it began.
func RequireMintedSince(t *testing.T, start time.Time, account Account) {
	t.Helper()

	require.NotNil(t, account.Certificate, "the account carries no certificate")
	require.GreaterOrEqual(t, account.Certificate.CreatedAtUnixMs, start.Truncate(time.Millisecond).UnixMilli(),
		"the account was certified before the test began, so the test did not run its ceremony")
}

// RequireApart fails t naming the path of every pointer, map, slice or
// channel reachable from both a and b: two values that share none can be
// changed one without the other. The walk reads unexported fields and writes
// nothing. A value of one of the opaque types is compared by its address and
// not descended into; zero-sized values have no memory of their own and are
// not compared.
func RequireApart(t *testing.T, a, b any, opaque ...reflect.Type) {
	t.Helper()

	left := newWalk(opaque)
	left.value(reflect.ValueOf(a), "a")

	right := newWalk(opaque)
	right.value(reflect.ValueOf(b), "b")

	shared := sharedMemory(left.spans, right.spans)
	if len(shared) > 0 {
		require.FailNow(t, "the two values share memory", "%s", strings.Join(shared, "\n"))
	}
}

// RequireHolds fails t naming the path of every value of a banned type
// reachable from v. The walk reads unexported fields and writes nothing.
func RequireHolds(t *testing.T, v any, banned ...reflect.Type) {
	t.Helper()

	walk := newWalk(nil)
	walk.banned = banned
	walk.value(reflect.ValueOf(v), "v")

	if len(walk.found) > 0 {
		require.FailNow(t, "the value holds what it must not", "%s", strings.Join(walk.found, "\n"))
	}
}

// span is one piece of memory a walk reached: [start, end) and the path it
// was reached by.
type span struct {
	start, end uintptr
	path       string
}

// walk visits every value reachable from a root once, recording the memory
// each reference points to and the paths of values of banned types.
type walk struct {
	opaque  []reflect.Type
	banned  []reflect.Type
	visited map[visit]bool
	spans   []span
	found   []string
}

// visit is a reference already followed: the same address seen as the same
// type is not walked again, which ends cycles.
type visit struct {
	address uintptr
	length  int
	typ     reflect.Type
}

func newWalk(opaque []reflect.Type) *walk {
	return &walk{opaque: opaque, banned: nil, visited: map[visit]bool{}, spans: nil, found: nil}
}

func (w *walk) value(v reflect.Value, path string) {
	if !v.IsValid() {
		return
	}

	if slices.Contains(w.banned, v.Type()) {
		w.found = append(w.found, fmt.Sprintf("%s is a %s", path, v.Type()))
	}

	if !slices.Contains(w.opaque, v.Type()) {
		w.descend(v, path)

		return
	}

	if v.Kind() == reflect.Pointer && !v.IsNil() {
		w.record(v.Pointer(), 1, path)
	}
}

// descend walks what v refers to or holds.
func (w *walk) descend(v reflect.Value, path string) {
	switch v.Kind() { //nolint:exhaustive // the default case covers the kinds that hold no reference.
	case reflect.Pointer:
		w.pointer(v, path)
	case reflect.Interface:
		w.value(v.Elem(), path)
	case reflect.Struct:
		w.fields(v, path)
	case reflect.Array:
		w.elements(v, path)
	case reflect.Slice:
		w.slice(v, path)
	case reflect.Map:
		w.mapping(v, path)
	case reflect.Chan:
		w.channel(v, path)
	default:
		// Numbers, strings, booleans and funcs: a string is immutable and a
		// func value names code, so neither is memory one value could change
		// under another.
	}
}

func (w *walk) fields(v reflect.Value, path string) {
	for i := range v.NumField() {
		w.value(v.Field(i), path+"."+v.Type().Field(i).Name)
	}
}

func (w *walk) elements(v reflect.Value, path string) {
	for i := range v.Len() {
		w.value(v.Index(i), fmt.Sprintf("%s[%d]", path, i))
	}
}

func (w *walk) channel(v reflect.Value, path string) {
	if !v.IsNil() && w.first(v.Pointer(), 0, v.Type()) {
		w.record(v.Pointer(), 1, path)
	}
}

func (w *walk) pointer(v reflect.Value, path string) {
	if v.IsNil() || !w.first(v.Pointer(), 0, v.Type()) {
		return
	}

	w.record(v.Pointer(), v.Type().Elem().Size(), path)
	w.value(v.Elem(), "(*"+path+")")
}

func (w *walk) slice(v reflect.Value, path string) {
	if v.IsNil() || v.Cap() == 0 || !w.first(v.Pointer(), v.Len(), v.Type()) {
		return
	}

	w.record(v.Pointer(), uintptr(v.Cap())*v.Type().Elem().Size(), path)
	w.elements(v, path)
}

func (w *walk) mapping(v reflect.Value, path string) {
	if v.IsNil() || !w.first(v.Pointer(), 0, v.Type()) {
		return
	}

	w.record(v.Pointer(), 1, path)

	entries := v.MapRange()
	for entries.Next() {
		key := fmt.Sprintf("%s[%v]", path, entries.Key())
		w.value(entries.Key(), key+" (key)")
		w.value(entries.Value(), key)
	}
}

// first reports whether the reference is seen for the first time, and marks
// it seen.
func (w *walk) first(address uintptr, length int, typ reflect.Type) bool {
	seen := visit{address: address, length: length, typ: typ}
	if w.visited[seen] {
		return false
	}

	w.visited[seen] = true

	return true
}

func (w *walk) record(start, size uintptr, path string) {
	if size == 0 {
		return
	}

	w.spans = append(w.spans, span{start: start, end: start + size, path: path})
}

// sharedMemory names every span of right that overlaps a span of left, and
// every span of left that overlaps one of right.
func sharedMemory(left, right []span) []string {
	const leftSide, rightSide = 0, 1

	type sided struct {
		span

		side int
	}

	all := make([]sided, 0, len(left)+len(right))
	for _, s := range left {
		all = append(all, sided{span: s, side: leftSide})
	}

	for _, s := range right {
		all = append(all, sided{span: s, side: rightSide})
	}

	slices.SortFunc(all, func(x, y sided) int { return cmp.Compare(x.start, y.start) })

	// widest is, for each side, the span reaching furthest among those that
	// start at or before the one being looked at.
	var (
		widest [2]*sided
		shared []string
	)

	for i := range all {
		current := &all[i]

		if other := widest[1-current.side]; other != nil && other.end > current.start {
			shared = append(shared, fmt.Sprintf("%s and %s", other.path, current.path))
		}

		if own := widest[current.side]; own == nil || current.end > own.end {
			widest[current.side] = current
		}
	}

	return shared
}
