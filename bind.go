package main

import (
	"errors"
	"net"
	"strings"
	"syscall"
	"time"
)

// bindSpec: "auto", "off" или имя интерфейса
var bindSpec = "auto"

func vpnName(name string) bool {
	n := strings.ToLower(name)
	for _, w := range []string{"warp", "nord", "proton", "outline", "amnezia", "happ", "singbox", "sing-box", "ppp", "ipsec"} {
		if strings.Contains(n, w) {
			return true
		}
	}
	return virtualIface(name)
}

func bindIface() (*net.Interface, error) {
	if bindSpec != "auto" {
		return net.InterfaceByName(bindSpec)
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 ||
			len(i.HardwareAddr) != 6 || vpnName(i.Name) {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if ip, ok := a.(*net.IPNet); ok && ip.IP.To4() != nil && !ip.IP.IsLinkLocalUnicast() {
				return &i, nil
			}
		}
	}
	return nil, errors.New("bind: не найден Ethernet или Wi-Fi")
}

// dialNet: исходящее соединение в сеть через выбранный интерфейс.
// Интерфейс не найден: ошибка, а не выход через VPN.
func dialNet(addr string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	host, _, _ := net.SplitHostPort(addr)
	if ip := net.ParseIP(host); bindSpec != "off" && (ip == nil || !ip.IsLoopback()) {
		ifc, err := bindIface()
		if err != nil {
			return nil, err
		}
		d.Control = func(network, _ string, c syscall.RawConn) error {
			var serr error
			if err := c.Control(func(fd uintptr) { serr = bindSocket(fd, network, ifc) }); err != nil {
				return err
			}
			return serr
		}
	}
	return d.Dial("tcp", addr)
}
