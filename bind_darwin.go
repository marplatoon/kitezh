package main

import (
	"net"
	"syscall"
)

func bindSocket(fd uintptr, network string, i *net.Interface) error {
	if network == "tcp6" {
		return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, 125, i.Index) // IPV6_BOUND_IF
	}
	return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, 25, i.Index) // IP_BOUND_IF
}
