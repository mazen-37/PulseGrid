//go:build !windows

package main

import "errors"

func dpapi(protect bool, input []byte) ([]byte, error) {
	return nil, errors.New("DPAPI is Windows only")
}
