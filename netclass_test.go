package main

import (
	"net/netip"
	"testing"
)

func TestNetclass(t *testing.T) {
	cases := []struct {
		addrs []string
		class string
		shown string
	}{
		{[]string{"192.168.1.5"}, netHome, "192.168.1.5"},
		{[]string{"10.0.0.4", "8.8.8.8"}, netServer, "8.8.8.8"},
		{[]string{"8.8.8.8", "10.0.0.4"}, netServer, "8.8.8.8"},
		{[]string{"10.1.2.3", "192.168.0.9"}, netHome, "10.1.2.3"},
		{[]string{"127.0.0.1"}, netUnknown, ""},
		{[]string{"169.254.3.3"}, netUnknown, ""},
		{[]string{"172.16.0.1"}, netHome, "172.16.0.1"},
		{[]string{"172.31.255.255"}, netHome, "172.31.255.255"},
		{[]string{"172.15.0.1"}, netServer, "172.15.0.1"},
		{[]string{"172.32.0.1"}, netServer, "172.32.0.1"},
		{[]string{"100.64.0.1"}, netHome, "100.64.0.1"},
		{[]string{"100.127.255.255"}, netHome, "100.127.255.255"},
		{[]string{"100.63.255.255"}, netServer, "100.63.255.255"},
		{[]string{"100.128.0.1"}, netServer, "100.128.0.1"},
		{[]string{"192.169.0.1"}, netServer, "192.169.0.1"},
		{[]string{"203.0.113.5"}, netServer, "203.0.113.5"},
		{[]string{"26.12.34.56"}, netUnknown, ""},
		{[]string{"26.12.34.56", "192.168.1.5"}, netHome, "192.168.1.5"},
		{[]string{"25.1.2.3", "10.0.0.4"}, netHome, "10.0.0.4"},
		{[]string{"fe80::1"}, netUnknown, ""},
		{[]string{"2001:db8::1"}, netUnknown, ""},
		{[]string{"::ffff:192.168.1.7"}, netHome, "192.168.1.7"},
		{nil, netUnknown, ""},
	}
	for _, c := range cases {
		var addrs []netip.Addr
		for _, s := range c.addrs {
			addrs = append(addrs, netip.MustParseAddr(s))
		}
		class, shown := classifyAddrs(addrs)
		got := ""
		if shown.IsValid() {
			got = shown.String()
		}
		if class != c.class || got != c.shown {
			t.Errorf("%v: получили %s %q, ждали %s %q", c.addrs, class, got, c.class, c.shown)
		}
	}
}

func TestVirtualIface(t *testing.T) {
	yes := []string{"Radmin VPN", "Ethernet 2 (Hamachi)", "ZeroTier One [abc]", "vEthernet (WSL)",
		"VMware Network Adapter VMnet8", "VirtualBox Host-Only Network", "tun0", "tailscale0", "docker0", "wg0"}
	no := []string{"Ethernet", "Wi-Fi", "eth0", "enp3s0", "wlan0", "Подключение по локальной сети"}
	for _, n := range yes {
		if !virtualIface(n) {
			t.Errorf("%q должен считаться виртуальным", n)
		}
	}
	for _, n := range no {
		if virtualIface(n) {
			t.Errorf("%q не должен считаться виртуальным", n)
		}
	}
}
