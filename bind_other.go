//go:build !linux && !darwin && !windows

package main

import "net"

func bindSocket(uintptr, string, *net.Interface) error { return nil }
