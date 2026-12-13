package main

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/flynn/noise"
)

const connectTimeout = 10 * time.Second

const relayIdleTimeout = 5 * time.Minute

func runRelay(cs noise.CipherSuite, kp noise.DHKey, addr string, allow map[netip.AddrPort]bool, rt *routingTable) error {
	ln, err := listenUTLS(addr)
	if err != nil {
		return err
	}
	defer ln.Close()
	fmt.Println("Релей слушает на", addr)

	acceptLoop(ln, cs, kp, func(p peer) {
		handleCircuit(p, circuitCfg{cs: cs, kp: kp, allow: allow, dht: rt})
	})
	return nil
}

func parseAllowList(s string) (map[netip.AddrPort]bool, error) {
	allow := make(map[netip.AddrPort]bool)
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		ap, err := netip.ParseAddrPort(item)
		if err != nil {
			return nil, fmt.Errorf("%q: нужен ip:порт, домены нельзя (%v)", item, err)
		}
		allow[netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())] = true
	}
	if len(allow) == 0 {
		return nil, fmt.Errorf("список пустой")
	}
	return allow, nil
}

func targetAllowed(allow map[netip.AddrPort]bool, target string) bool {
	ap, err := netip.ParseAddrPort(target)
	if err != nil {
		return false
	}
	return allow[netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())]
}
