package seal

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// Take 依釋放順序（登記的反序）取出符合條件的項目，取出的由呼叫端釋放，剩下的照常由 Release 處理。
func TestResourceBagTake(t *testing.T) {
	var order []string
	bag := &ResourceBag{}
	for _, name := range []string{"a", "b", "c", "d"} {
		bag.AddFunc(name, func(context.Context) error {
			order = append(order, name)
			if name == "b" {
				return errors.New("boom")
			}
			if name == "d" {
				panic("bad")
			}
			return nil
		})
	}
	taken := bag.Take(func(name string) bool { return name == "b" || name == "d" })
	require.Len(t, taken, 2)
	require.Equal(t, []string{"d", "b"}, []string{taken[0].Name(), taken[1].Name()})
	require.Equal(t, []string{"a", "c"}, bag.Names())
	require.Empty(t, order, "取出不等於釋放")

	require.EqualError(t, taken[0].Release(context.Background()), `seal: 釋放 "d" 時 panic: bad`)
	require.EqualError(t, taken[1].Release(context.Background()), `seal: 釋放 "b" 失敗: boom`)
	require.NoError(t, bag.Release(context.Background()))
	require.Equal(t, []string{"d", "b", "c", "a"}, order)
	require.Empty(t, bag.Take(func(string) bool { return true }), "釋放之後沒有可取的")
}
