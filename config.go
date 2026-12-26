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
	"unicode"
)

type tunnelCfg struct {
	local		string
	target		string
	targetKey	[]byte
	hops		int
	pool		int
	addr		string
	port		int
}

type serviceCfg struct {
	port	int
	local	string
	name	string
	key	string
	hops	int
	points	int
}

const (
	defaultServicePort	= 80
	maxServices		= 16
	maxServiceKeys		= 8
	hsDefaultPoints		= 3
	serviceKeyFile		= "service.key"
)

type nodeConfig struct {
	listen		string
	key		string
	peers		string
	announce	string
	allow		map[netip.AddrPort]bool
	shape		string
	web		string
	tunnels		[]tunnelCfg
	services	[]serviceCfg

	serviceHops	int

	noTransit	bool

	proxy	proxyCfg
}

type proxyCfg struct {
	off	bool
	listen	string
	hops	int
	pool	int
}

const (
	defaultProxyListen	= "127.0.0.1:7576"
	defaultProxyHops	= 2
	defaultProxyPool	= 2
)

func defaultProxy() proxyCfg {
	return proxyCfg{listen: defaultProxyListen, hops: defaultProxyHops, pool: defaultProxyPool}
}

func normalizeProxyListen(v string) (string, error) {
	host, port, err := net.SplitHostPort(v)
	if err != nil {
		return "", fmt.Errorf("httpproxy: нужен 127.0.0.1:порт или off (%v)", err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	num, err := strconv.Atoi(port)
	if err != nil || num < 1 || num > 65535 {
		return "", fmt.Errorf("httpproxy: порт %q должен быть числом от 1 до 65535", port)
	}
	a, err := netip.ParseAddr(host)
	if err != nil || !a.IsLoopback() {
		return "", fmt.Errorf("httpproxy: прокси должен слушать только этот компьютер (127.0.0.1), не %q", host)
	}
	return net.JoinHostPort(a.String(), port), nil
}

func parseProxy(a []string) (proxyCfg, error) {
	p := defaultProxy()
	if len(a) == 0 {
		return p, errors.New("httpproxy: нужно 'адрес:порт [hops=N] [pool=N]' или off")
	}
	if a[0] == "off" {
		if len(a) != 1 {
			return p, errors.New("httpproxy off: после off параметров быть не должно")
		}
		p.off = true
		return p, nil
	}
	l, err := normalizeProxyListen(a[0])
	if err != nil {
		return p, err
	}
	p.listen = l
	for _, opt := range a[1:] {
		k, v, ok := strings.Cut(opt, "=")
		num, err := strconv.Atoi(v)
		if !ok || err != nil {
			return p, fmt.Errorf("httpproxy: параметр %q, нужно имя=число (hops, pool)", opt)
		}
		switch k {
		case "hops":
			if num < 1 || num > 6 {
				return p, fmt.Errorf("httpproxy: hops=%d: длина цепочки от 1 до 6", num)
			}
			p.hops = num
		case "pool":
			if num < 1 || num > 10 {
				return p, fmt.Errorf("httpproxy: pool=%d: цепочек на адрес от 1 до 10", num)
			}
			p.pool = num
		default:
			return p, fmt.Errorf("httpproxy: неизвестный параметр %q, можно hops и pool", k)
		}
	}
	return p, nil
}

func loadConfig(path string) (*nodeConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &nodeConfig{key: "node.key", web: defaultWeb, proxy: defaultProxy()}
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
		if name != "tunnel" && name != "service" {
			if seen[name] {
				return fail("%s указано дважды", name)
			}
			seen[name] = true
		}

		switch name {
		case "via":
			return fail("via убран: узел сам выбирает шлюзы")
		case "forward":
			return fail("forward заменён директивой service")
		case "listen", "key", "peers", "announce", "allow", "shape", "web", "servicehops", "transit", "bind":
			if len(args) != 1 {
				return fail("%s: нужен ровно один параметр", name)
			}
			if err := cfg.setOne(name, args[0]); err != nil {
				return fail("%v", err)
			}
		case "httpproxy":
			p, err := parseProxy(args)
			if err != nil {
				return fail("%v", err)
			}
			cfg.proxy = p
		case "tunnel":
			t, err := parseTunnel(args)
			if err != nil {
				return fail("%v", err)
			}
			cfg.tunnels = append(cfg.tunnels, t)
		case "service":
			sv, err := parseService(args)
			if err != nil {
				return fail("%v", err)
			}
			cfg.services = append(cfg.services, sv)
		default:
			return fail("неизвестная директива %q", name)
		}
	}

	for i := range cfg.services {
		cfg.fillService(&cfg.services[i])
	}
	if err := checkConfig(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *nodeConfig) fillService(s *serviceCfg) {
	if s.key == "" {
		s.key = serviceKeyFile
	}
	if s.hops == 0 {
		s.hops = c.serviceHops
		if s.hops < 1 {
			s.hops = hsDefaultHops
		}
	}
	if s.points == 0 {
		s.points = hsDefaultPoints
	}
}

func checkKeyFileName(v string) error {
	if len(v) < 5 || len(v) > 64 || !strings.HasSuffix(v, ".key") || v[0] == '.' {
		return fmt.Errorf("имя файла ключа %q не подходит: нужно что-то вроде service-2.key (до 64 знаков, на конце .key)", v)
	}
	for _, c := range v {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-'
		if !ok {
			return fmt.Errorf("в имени файла ключа %q есть недопустимый знак %q: можно латинские буквы, цифры, '.', '_' и '-', без путей", v, string(c))
		}
	}
	return nil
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
		if v == announceAuto {
			c.announce = announceAuto
			return nil
		}
		ap, err := netip.ParseAddrPort(v)
		if err != nil {
			return fmt.Errorf("announce: нужен auto или ip:порт, домены нельзя (%v)", err)
		}
		if ap.Addr().IsUnspecified() {
			return errors.New("announce: нужен настоящий внешний IP, а не 0.0.0.0")
		}
		c.announce = ap.String()
	case "allow":
		a, err := parseAllowList(v)
		if err != nil {
			return fmt.Errorf("allow: %v", err)
		}
		c.allow = a
	case "bind":
		bindSpec = v
	case "shape":
		c.shape = v
	case "servicehops":
		h, err := strconv.Atoi(v)
		if err != nil || h < 1 || h > 6 {
			return errors.New("servicehops: длина цепочки сервиса от 1 до 6")
		}
		c.serviceHops = h
	case "transit":
		switch v {
		case "on":
			c.noTransit = false
		case "off":
			c.noTransit = true
		default:
			return errors.New("transit: нужно on или off")
		}
	case "web":
		w, err := normalizeWeb(v)
		if err != nil {
			return err
		}
		c.web = w
	}
	return nil
}

func (c *nodeConfig) listenAddr() string {
	if c.noTransit {
		return ""
	}
	return c.listen
}

const announceAuto = "auto"

const defaultWeb = "127.0.0.1:7575"

func normalizeWeb(v string) (string, error) {
	if v == "off" {
		return "", nil
	}
	host, port, err := net.SplitHostPort(v)
	if err != nil {
		return "", fmt.Errorf("web: нужен 127.0.0.1:порт или off (%v)", err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	num, err := strconv.Atoi(port)
	if err != nil || num < 1 || num > 65535 {
		return "", fmt.Errorf("web: порт %q должен быть числом от 1 до 65535", port)
	}
	a, err := netip.ParseAddr(host)
	if err != nil || !a.IsLoopback() {
		return "", fmt.Errorf("web: слушать можно только на 127.0.0.1 или ::1, не на %q", host)
	}
	return net.JoinHostPort(a.String(), port), nil
}

func splitTunnelAddr(v string) (string, int, error) {
	host, port := strings.ToLower(strings.TrimSpace(v)), defaultServicePort
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		pn, err := strconv.Atoi(host[i+1:])
		if err != nil || pn < 1 || pn > 65535 {
			return "", 0, fmt.Errorf("порт после двоеточия должен быть числом от 1 до 65535")
		}
		host, port = host[:i], pn
	}
	if _, err := parseHsAddress(host); err != nil {
		return "", 0, fmt.Errorf("это не адрес Kitezh: %v", err)
	}
	return host, port, nil
}

func parseTunnelOpts(t *tunnelCfg, opts []string) error {
	for _, opt := range opts {
		k, v, ok := strings.Cut(opt, "=")
		num, err := strconv.Atoi(v)
		if !ok || err != nil || num < 1 {
			return fmt.Errorf("tunnel: параметр %q, нужно имя=число, число от 1", opt)
		}
		switch k {
		case "hops":
			t.hops = num
		case "pool":
			t.pool = num
		default:
			return fmt.Errorf("tunnel: неизвестный параметр %q", k)
		}
	}
	return nil
}

func parseTunnelLocal(v string) (string, error) {
	if n, err := strconv.Atoi(v); err == nil {
		if n < 1 || n > 65535 {
			return "", fmt.Errorf("tunnel: локальный порт %q должен быть числом от 1 до 65535", v)
		}
		return "127.0.0.1:" + strconv.Itoa(n), nil
	}
	if _, _, err := net.SplitHostPort(v); err != nil {
		return "", fmt.Errorf("tunnel: локальный адрес %q: %v", v, err)
	}
	if lp, err := netip.ParseAddrPort(v); err == nil && !lp.Addr().IsLoopback() {
		fmt.Println("Внимание: tunnel", v, "слушает не на loopback, до него дотянутся другие машины")
	}
	return v, nil
}

func parseTunnel(a []string) (tunnelCfg, error) {
	t := tunnelCfg{hops: 2, pool: 3}
	if len(a) < 2 {
		return t, errors.New("tunnel: нужно 'локальный_порт адрес.b32.kitezh[:порт]'")
	}
	local, err := parseTunnelLocal(a[0])
	if err != nil {
		return t, err
	}
	t.local = local

	if len(a) == 2 || strings.Contains(a[2], "=") || strings.Contains(a[1], hsSuffix) {
		host, port, err := splitTunnelAddr(a[1])
		if err != nil {
			return t, fmt.Errorf("tunnel: %v", err)
		}
		t.addr, t.port = host, port
		return t, parseTunnelOpts(&t, a[2:])
	}

	if strings.HasPrefix(a[1], "@") {
		return t, errors.New("tunnel: @ip:порт убран, узел сам выбирает шлюзы; нужен адрес сервиса .b32.kitezh")
	}
	tp, err := netip.ParseAddrPort(a[1])
	if err != nil {
		return t, fmt.Errorf("tunnel: цель %q: нужен ip:порт, домены нельзя (%v)", a[1], err)
	}
	t.target = tp.String()
	key, err := hex.DecodeString(a[2])
	if err != nil || len(key) != keySize {
		return t, errors.New("tunnel: ключ цели должен быть 64 hex-символа (32 байта)")
	}
	t.targetKey = key
	return t, parseTunnelOpts(&t, a[3:])
}

func checkServiceName(v string) error {
	r := []rune(v)
	if len(r) == 0 || len(r) > 32 {
		return errors.New("имя должно быть от 1 до 32 знаков")
	}
	for _, c := range r {
		if !unicode.IsLetter(c) && !unicode.IsDigit(c) && c != '-' && c != '_' && c != '.' {
			return fmt.Errorf("в имени %q есть недопустимый знак %q: можно буквы, цифры, '-', '_' и '.'", v, string(c))
		}
	}
	return nil
}

func parseService(a []string) (serviceCfg, error) {
	var s serviceCfg
	if len(a) < 2 {
		return s, errors.New("service: нужно 'порт локальный_ip:порт [name=слово] [key=файл] [hops=N] [points=N]'")
	}
	port, err := strconv.Atoi(a[0])
	if err != nil || port < 1 || port > 65535 {
		return s, fmt.Errorf("service: порт %q должен быть числом от 1 до 65535", a[0])
	}
	s.port = port
	lp, err := netip.ParseAddrPort(a[1])
	if err != nil {
		return s, fmt.Errorf("service: локальный адрес %q: нужен ip:порт, например 127.0.0.1:8000, домены нельзя (%v)", a[1], err)
	}
	if lp.Addr().IsUnspecified() || lp.Port() == 0 {
		return s, fmt.Errorf("service: локальный адрес %q не подходит: укажи, например, 127.0.0.1:8000", a[1])
	}
	s.local = lp.String()
	for _, opt := range a[2:] {
		k, v, ok := strings.Cut(opt, "=")
		if !ok {
			return s, fmt.Errorf("service: параметр %q, нужно имя=значение (name, key, hops, points)", opt)
		}
		switch k {
		case "name":
			if err := checkServiceName(v); err != nil {
				return s, fmt.Errorf("service: %v", err)
			}
			s.name = v
		case "key":
			if err := checkKeyFileName(v); err != nil {
				return s, fmt.Errorf("service: %v", err)
			}
			s.key = v
		case "hops":
			num, err := strconv.Atoi(v)
			if err != nil || num < 1 || num > 6 {
				return s, fmt.Errorf("service: hops=%q: длина туннеля от 1 до 6", v)
			}
			s.hops = num
		case "points":
			num, err := strconv.Atoi(v)
			if err != nil || num < 1 || num > hsMaxPoints {
				return s, fmt.Errorf("service: points=%q: точек входа от 1 до %d", v, hsMaxPoints)
			}
			s.points = num
		default:
			return s, fmt.Errorf("service: неизвестный параметр %q, можно name, key, hops, points", k)
		}
	}
	return s, nil
}
