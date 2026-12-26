package main

import (
	"math/bits"
	"net"
	"syscall"
)

func bindSocket(fd uintptr, network string, i *net.Interface) error {
	h := syscall.Handle(fd)
	if network == "tcp6" {
		return syscall.SetsockoptInt(h, syscall.IPPROTO_IPV6, 31, i.Index) // IPV6_UNICAST_IF
	}
	// IP_UNICAST_IF ждёт индекс в сетевом порядке байт
	return syscall.SetsockoptInt(h, syscall.IPPROTO_IP, 31, int(bits.ReverseBytes32(uint32(i.Index))))
}
