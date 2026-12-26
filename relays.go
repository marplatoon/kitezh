package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"strings"
	"time"
)

const chainTimeout = 30 * time.Second

type relayHop struct {
	addr string
	key  []byte
}

func parseRelaysFile(path string) ([]relayHop, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	text := strings.TrimPrefix(string(data), "\ufeff")

	var hops []relayHop
	for i, line := range strings.Split(text, "\n") {
		n := i + 1
		if j := strings.IndexByte(line, '#'); j >= 0 {
			line = line[:j]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 2 {
			return nil, fmt.Errorf("%s, строка %d: нужно 'ip:порт ключ', а полей %d", path, n, len(fields))
		}
		ap, err := netip.ParseAddrPort(fields[0])
		if err != nil {
			return nil, fmt.Errorf("%s, строка %d: %q: нужен ip:порт, домены нельзя (%v)", path, n, fields[0], err)
		}
		key, err := hex.DecodeString(fields[1])
		if err != nil || len(key) != keySize {
			return nil, fmt.Errorf("%s, строка %d: ключ должен быть 64 hex-символа (32 байта)", path, n)
		}
		hops = append(hops, relayHop{addr: ap.String(), key: key})
	}
	if len(hops) == 0 {
		return nil, fmt.Errorf("%s: ни одного релея", path)
	}
	return hops, nil
}

func hopGroup(addr string) string {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return addr
	}
	a := ap.Addr().Unmap()
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() {
		return ap.String()
	}
	return subnetKey(addr)
}

func pickHops(table []relayHop, n int, target string) ([]relayHop, error) {
	used := map[string]bool{}
	if tAP, err := netip.ParseAddrPort(target); err == nil {
		used[hopGroup(tAP.String())] = true
	}

	pool := append([]relayHop(nil), table...)
	out := make([]relayHop, 0, n)
	for i := 0; i < len(pool) && len(out) < n; i++ {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(len(pool)-i)))
		if err != nil {
			return nil, err
		}
		k := i + int(j.Int64())
		pool[i], pool[k] = pool[k], pool[i]

		group := hopGroup(pool[i].addr)
		if used[group] {
			continue
		}
		used[group] = true
		out = append(out, pool[i])
	}
	if len(out) < n {
		return nil, fmt.Errorf("пиров в разных подсетях %d, а нужно %d во вкладке \"NetDB\"", len(out), n)
	}
	return out, nil
}
