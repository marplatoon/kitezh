package main

import (
	"net"
	"syscall"
)

func bindSocket(fd uintptr, network string, i *net.Interface) error {
	return syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, i.Name)
}
