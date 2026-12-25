//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func dpapi(protect bool, input []byte) ([]byte, error) {
	if len(input) == 0 {
		input = []byte{0}
	}
	in := dataBlob{cbData: uint32(len(input)), pbData: &input[0]}
	var out dataBlob
	dll := syscall.NewLazyDLL("crypt32.dll")
	name := "CryptUnprotectData"
	if protect {
		name = "CryptProtectData"
	}
	proc := dll.NewProc(name)
	r, _, err := proc.Call(
		uintptr(unsafe.Pointer(&in)), 0, 0, 0, 0, 0,
		uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return nil, err
	}
	defer syscall.NewLazyDLL("kernel32.dll").NewProc("LocalFree").Call(uintptr(unsafe.Pointer(out.pbData)))
	result := make([]byte, out.cbData)
	copy(result, unsafe.Slice(out.pbData, out.cbData))
	return result, nil
}
