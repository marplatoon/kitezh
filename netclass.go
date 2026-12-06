package main

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const (
	netServer  = "server"
	netHome    = "home"
	netUnknown = "unknown"

	defaultListenPort = 9000
)

var nonPublicV4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("25.0.0.0/8"),
	netip.MustParsePrefix("26.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/3"),
}

var lanV4 = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

func inPrefixes(a netip.Addr, list []netip.Prefix) bool {
	for _, p := range list {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func isPublicV4(a netip.Addr) bool {
	a = a.Unmap()
	return a.Is4() && !inPrefixes(a, nonPublicV4)
}

func classifyAddrs(addrs []netip.Addr) (string, netip.Addr) {
	var home netip.Addr
	for _, a := range addrs {
		a = a.Unmap()
		if isPublicV4(a) {
			return netServer, a
		}
		if !home.IsValid() && a.Is4() && inPrefixes(a, lanV4) {
			home = a
		}
	}
	if home.IsValid() {
		return netHome, home
	}
	return netUnknown, netip.Addr{}
}

func defaultRouteAddr() (netip.Addr, bool) {
	c, err := net.Dial("udp4", "8.8.8.8:80")
	if err != nil {
		return netip.Addr{}, false
	}
	defer c.Close()
	ua, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.Addr{}, false
	}
	ip, ok := netip.AddrFromSlice(ua.IP)
	if !ok {
		return netip.Addr{}, false
	}
	ip = ip.Unmap()
	if !ip.Is4() || ip.IsUnspecified() {
		return netip.Addr{}, false
	}
	return ip, true
}

func virtualIface(name string) bool {
	n := strings.ToLower(name)
	for _, p := range []string{"tun", "tap", "wg", "br-", "zt"} {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	for _, w := range []string{"radmin", "hamachi", "zerotier", "tailscale", "wireguard", "vpn",
		"vmware", "vmnet", "virtualbox", "vboxnet", "vethernet", "hyper-v", "wsl", "docker",
		"veth", "virbr", "tunnel"} {
		if strings.Contains(n, w) {
			return true
		}
	}
	return false
}

func classifyLocalAddrs() (string, string) {
	if ip, ok := defaultRouteAddr(); ok {
		if class, shown := classifyAddrs([]netip.Addr{ip}); shown.IsValid() {
			return class, shown.String()
		}
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return netUnknown, ""
	}
	var addrs []netip.Addr
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 || virtualIface(ifc.Name) {
			continue
		}
		list, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range list {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if ip, ok := netip.AddrFromSlice(ipn.IP); ok {
				addrs = append(addrs, ip)
			}
		}
	}
	class, shown := classifyAddrs(addrs)
	if !shown.IsValid() {
		return class, ""
	}
	return class, shown.String()
}

func freeListenPort(start int) int {
	for p := start; p < start+200 && p <= 65535; p++ {
		ln, err := net.Listen("tcp", ":"+strconv.Itoa(p))
		if err == nil {
			ln.Close()
			return p
		}
	}
	return start
}
