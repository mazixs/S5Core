//go:build !linux

package main

import (
	"errors"
	"io"
)

func openTUN(string) (io.ReadWriteCloser, int, error) {
	return nil, 0, errors.New("the TUN link requires Linux")
}
