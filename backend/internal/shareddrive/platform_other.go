//go:build !linux

package shareddrive

import (
	"errors"
	"os"
	"syscall"
)

var errUnsupported = errors.New("shared drive: unsupported platform")

// RunHelper 非 Linux 平台沒有子程序。
func RunHelper([]string) (int, bool) { return 0, false }

func helperProcAttr() *syscall.SysProcAttr { return nil }
func openRoot(string) (*os.File, error)    { return nil, errUnsupported }
func prepareRoot(*os.File) error           { return errUnsupported }
func diskSpace(*os.File) (space, error)    { return space{}, errUnsupported }
