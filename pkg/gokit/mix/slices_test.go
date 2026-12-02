package mix_test

import (
	"errors"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/pkg/gokit/mix"
)

func TestSliceConvert(t *testing.T) {
	t.Parallel()

	t.Run("int to string", func(t *testing.T) {
		t.Parallel()

		input := []int{1, 2, 3, 4, 5}
		expected := []string{"1", "2", "3", "4", "5"}
		result := mix.SliceConvert(input, strconv.Itoa)
		require.Equal(t, expected, result)
	})

	t.Run("int to int64", func(t *testing.T) {
		t.Parallel()

		input := []int{1, 2, 3, 4, 5}
		expected := []int64{1, 2, 3, 4, 5}
		result := mix.SliceConvert(input, func(x int) int64 { return int64(x) })
		require.Equal(t, expected, result)
	})

	t.Run("via ToString adapter", func(t *testing.T) {
		t.Parallel()
		input := []time.Month{time.January, time.February, time.March}
		expected := []string{time.January.String(), time.February.String(), time.March.String()}
		result := mix.SliceConvert(input, mix.ToString)
		require.Equal(t, expected, result)
	})

	t.Run("via ToAny adapter", func(t *testing.T) {
		t.Parallel()
		input := []int{1, 2, 3}
		result := mix.SliceConvert(input, mix.ToAny)
		require.Equal(t, []any{1, 2, 3}, result)
	})
}

func TestSliceConvertWithError(t *testing.T) {
	t.Parallel()

	t.Run("int to string", func(t *testing.T) {
		t.Parallel()

		input := []int{1, 2, 3, 4, 5}
		expected := []string{"1", "2", "3", "4", "5"}
		result, err := mix.SliceConvertWithError(input, func(x int) (string, error) {
			return strconv.Itoa(x), nil
		})
		require.NoError(t, err)
		require.Equal(t, expected, result)
	})

	t.Run("when returns error", func(t *testing.T) {
		t.Parallel()
		input := []int{0}
		exp := errors.New("error")
		result, err := mix.SliceConvertWithError(input, func(_ int) (string, error) {
			return "", exp
		})
		require.ErrorIs(t, err, exp)
		require.Empty(t, result)
	})
}

func TestHasDuplicates(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		elements []string
		expected bool
	}{
		{
			name:     "No Duplicates",
			elements: []string{"apple", "banana", "orange", "grape", "kiwi"},
			expected: false,
		},
		{
			name:     "Has Duplicates",
			elements: []string{"apple", "banana", "orange", "apple", "banana", "grape", "kiwi"},
			expected: true,
		},
		{
			name:     "Empty Slice",
			elements: []string{},
			expected: false,
		},
		{
			name:     "Single Element",
			elements: []string{"apple"},
			expected: false,
		},
		{
			name:     "All Duplicates",
			elements: []string{"apple", "apple", "apple"},
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			actual := mix.HasDuplicates(tt.elements)
			require.Equal(t, tt.expected, actual)
		})
	}
}

func TestUnique(t *testing.T) {
	t.Parallel()

	t.Run("when contains duplicate items", func(t *testing.T) {
		t.Parallel()

		s := []int{1, 2, 3, 3, 4, 1, 5, 5, 5, 6, 5}
		act := mix.Unique(s)
		exp := []int{1, 2, 3, 4, 5, 6}
		require.Equal(t, exp, act)
	})

	t.Run("when contains unique items", func(t *testing.T) {
		t.Parallel()

		exp := []int{1, 2, 3, 4, 5, 6}
		act := mix.Unique(exp)
		require.Equal(t, exp, act)
	})
}

func TestUniqueValues(t *testing.T) {
	t.Parallel()

	type User struct {
		Name string
		City string
	}

	t.Run("unique cities", func(t *testing.T) {
		t.Parallel()

		users := []User{
			{Name: "A", City: "Paris"},
			{Name: "B", City: "London"},
			{Name: "C", City: "Paris"},
			{Name: "D", City: "Berlin"},
		}

		out := mix.UniqueValues(users, func(u User) string { return u.City })

		require.ElementsMatch(t, []string{"Paris", "London", "Berlin"}, out)
	})

	t.Run("empty input", func(t *testing.T) {
		t.Parallel()

		var users []User

		out := mix.UniqueValues(users, func(u User) string { return u.City })

		require.Empty(t, out)
	})

	t.Run("all unique", func(t *testing.T) {
		t.Parallel()

		users := []User{
			{Name: "A", City: "Tokyo"},
			{Name: "B", City: "Rome"},
			{Name: "C", City: "Oslo"},
		}

		out := mix.UniqueValues(users, func(u User) string { return u.City })

		require.ElementsMatch(t, []string{"Tokyo", "Rome", "Oslo"}, out)
	})
}

func TestSliceToMap(t *testing.T) {
	t.Parallel()

	t.Run("primitive slice to map", func(t *testing.T) {
		t.Parallel()

		s := []string{"foo", "bar", "baz"}
		act := mix.SliceToMap(s, func(v string) string { return v })
		exp := map[string]string{
			"foo": "foo",
			"bar": "bar",
			"baz": "baz",
		}
		require.Equal(t, exp, act)
	})

	t.Run("custom type to map", func(t *testing.T) {
		t.Parallel()

		type user struct {
			ID   string
			Name string
		}
		user1 := user{ID: "1", Name: "John"}
		user2 := user{ID: "2", Name: "Doe"}
		s := []user{user1, user2}
		act := mix.SliceToMap(s, func(v user) string { return v.ID })
		exp := map[string]user{"1": user1, "2": user2}

		require.Equal(t, exp, act)
	})
}

func ExampleSliceConvert() {
	nums := []int{1, 2, 3}
	strs := mix.SliceConvert(nums, strconv.Itoa)
	fmt.Println(strs)
	// Output: [1 2 3]
}

func ExampleSliceConvertWithError() {
	nums, err := mix.SliceConvertWithError([]string{"1", "2", "3"}, strconv.Atoi)
	fmt.Println(nums, err)
	// Output: [1 2 3] <nil>
}

func ExampleUnique() {
	out := mix.Unique([]string{"a", "b", "a", "c", "b"})
	fmt.Println(out)
	// Output: [a b c]
}

func ExampleUniqueValues() {
	type user struct{ City string }
	users := []user{{"Paris"}, {"London"}, {"Paris"}}
	cities := mix.UniqueValues(users, func(u user) string { return u.City })
	fmt.Println(cities)
	// Output: [Paris London]
}

func ExampleHasDuplicates() {
	fmt.Println(mix.HasDuplicates([]int{1, 2, 3}))
	fmt.Println(mix.HasDuplicates([]int{1, 2, 1}))
	// Output:
	// false
	// true
}

func ExampleSliceToMap() {
	type user struct {
		ID   int
		Name string
	}
	users := []user{{1, "Alice"}, {2, "Bob"}}
	byID := mix.SliceToMap(users, func(u user) int { return u.ID })
	fmt.Println(byID[1].Name, byID[2].Name)
	// Output: Alice Bob
}
