package mix_test

import (
	"fmt"
	"time"

	"github.com/vilna-io/vks-signer/pkg/gokit/mix"
)

func ExampleToString() {
	months := []time.Month{time.January, time.February, time.March}
	names := mix.SliceConvert(months, mix.ToString)
	fmt.Println(names)
	// Output: [January February March]
}

func ExampleToAny() {
	nums := []int{1, 2, 3}
	out := mix.SliceConvert(nums, mix.ToAny)
	fmt.Println(out)
	// Output: [1 2 3]
}

func ExampleAsString() {
	type Email string
	emails := []Email{"alice@example.com", "bob@example.com"}
	strs := mix.SliceConvert(emails, mix.AsString)
	fmt.Println(strs)
	// Output: [alice@example.com bob@example.com]
}

func ExampleAsInt() {
	type UserID int
	ids := []UserID{10, 20, 30}
	ints := mix.SliceConvert(ids, mix.AsInt)
	fmt.Println(ints)
	// Output: [10 20 30]
}

func ExampleAsInt64() {
	type RowID int64
	ids := []RowID{100, 200, 300}
	ints := mix.SliceConvert(ids, mix.AsInt64)
	fmt.Println(ints)
	// Output: [100 200 300]
}
