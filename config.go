package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// tunnelCfg - одна строка tunnel: локальный порт, который становится TCP-потоком до цели
type tunnelCfg struct {
	local     string
	target    string // ip:порт цели; пусто, если цель за NAT (тогда viaAddr)
	viaAddr   string // ip:порт релея-посредника, на котором цель сидит слушателем
	targetKey []byte
	hops      int
	pool      int
}

// nodeConfig - что узел берёт из файла. Формат: директива и параметры через пробел,
// # начинает комментарий, tunnel можно повторять, остальное один раз
type nodeConfig struct {
	listen   string                  // где слушать; пусто = узел только клиент
	key      string                  // файл приватного ключа
	peers    string                  // файл пиров (bootstrap + найденные)
	announce string                  // внешний ip:порт, который публикуем; пусто = не анонсируемся
	via      string                  // ip:порт релея, на котором сидим слушателем (узел за NAT)
	allow    map[netip.AddrPort]bool // как -allow у релея
	forward  string                  // куда вести потоки (сервис за узлом)
	shape    string                  // как -shape
	tunnels  []tunnelCfg
}

func loadConfig(path string) (*nodeConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &nodeConfig{key: "node.key"}
	seen := map[string]bool{}
	text := strings.TrimPrefix(string(data), "\ufeff")

	for i, line := range strings.Split(text, "\n") {
		ln := i + 1
		fail := func(format string, a ...any) (*nodeConfig, error) {
			return nil, fmt.Errorf("%s, строка %d: %s", path, ln, fmt.Sprintf(format, a...))
		}
		if j := strings.IndexByte(line, '#'); j >= 0 {
			line = line[:j]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		name, args := f[0], f[1:]
		if name != "tunnel" {
			if seen[name] {
				return fail("%s указано дважды", name)
			}
			seen[name] = true
		}

		switch name {
		case "listen", "key", "peers", "announce", "via", "allow", "forward", "shape":
			if len(args) != 1 {
				return fail("%s: нужен ровно один параметр", name)
			}
			if err := cfg.setOne(name, args[0]); err != nil {
				return fail("%v", err)
			}
		case "tunnel":
			t, err := parseTunnel(args)
			if err != nil {
				return fail("%v", err)
			}
			cfg.tunnels = append(cfg.tunnels, t)
		default:
			return fail("неизвестная директива %q", name)
		}
	}

	if err := checkConfig(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *nodeConfig) setOne(name, v string) error {
	switch name {
	case "listen":
		if _, _, err := net.SplitHostPort(v); err != nil {
			return fmt.Errorf("listen: нужен :порт или ip:порт (%v)", err)
		}
		c.listen = v
	case "key":
		c.key = v
	case "peers":
		c.peers = v
	case "announce":
		ap, err := netip.ParseAddrPort(v)
		if err != nil {
			return fmt.Errorf("announce: нужен ip:порт, домены нельзя (%v)", err)
		}
		if ap.Addr().IsUnspecified() {
			return errors.New("announce: нужен настоящий внешний IP, а не 0.0.0.0")
		}
		c.announce = ap.String()
	case "via":
		ap, err := netip.ParseAddrPort(v)
		if err != nil {
			return fmt.Errorf("via: нужен ip:порт релея, домены нельзя (%v)", err)
		}
		c.via = ap.String()
	case "allow":
		a, err := parseAllowList(v)
		if err != nil {
			return fmt.Errorf("allow: %v", err)
		}
		c.allow = a
	case "forward":
		if _, _, err := net.SplitHostPort(v); err != nil {
			return fmt.Errorf("forward: нужен ip:порт (%v)", err)
		}
		c.forward = v
	case "shape":
		c.shape = v
	}
	return nil
}

// tunnel локальный_адрес цель ключ_цели [hops=N] [pool=N]
// цель: ip:порт, либо @ip:порт - это релей-посредник, на котором цель сидит
// слушателем за NAT; тогда hops считает и посредника (hops=1: только он)
func parseTunnel(a []string) (tunnelCfg, error) {
	t := tunnelCfg{hops: 2, pool: 3}
	if len(a) < 3 {
		return t, errors.New("tunnel: нужно 'локальный_ip:порт цель_ip:порт ключ_цели [hops=N] [pool=N]'")
	}
	if _, _, err := net.SplitHostPort(a[0]); err != nil {
		return t, fmt.Errorf("tunnel: локальный адрес %q: %v", a[0], err)
	}
	if lp, err := netip.ParseAddrPort(a[0]); err == nil && !lp.Addr().IsLoopback() {
		fmt.Println("Внимание: tunnel", a[0], "слушает не на loopback, до него дотянутся другие машины")
	}
	t.local = a[0]

	if strings.HasPrefix(a[1], "@") {
		vp, err := netip.ParseAddrPort(a[1][1:])
		if err != nil {
			return t, fmt.Errorf("tunnel: посредник %q: нужен @ip:порт (%v)", a[1], err)
		}
		t.viaAddr = vp.String()
	} else {
		tp, err := netip.ParseAddrPort(a[1])
		if err != nil {
			return t, fmt.Errorf("tunnel: цель %q: нужен ip:порт, домены нельзя (%v)", a[1], err)
		}
		t.target = tp.String()
	}

	key, err := hex.DecodeString(a[2])
	if err != nil || len(key) != keySize {
		return t, errors.New("tunnel: ключ цели должен быть 64 hex-символа (32 байта)")
	}
	t.targetKey = key

	for _, opt := range a[3:] {
		k, v, ok := strings.Cut(opt, "=")
		num, err := strconv.Atoi(v)
		if !ok || err != nil || num < 1 {
			return t, fmt.Errorf("tunnel: параметр %q, нужно имя=число, число от 1", opt)
		}
		switch k {
		case "hops":
			t.hops = num
		case "pool":
			t.pool = num
		default:
			return t, fmt.Errorf("tunnel: неизвестный параметр %q", k)
		}
	}
	return t, nil
}
