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

// tunnelCfg - одна строка tunnel: локальный порт, который становится TCP-потоком до цели
type tunnelCfg struct {
	local     string
	target    string // ip:порт цели (старый формат туннеля; для туннеля по адресу пусто)
	targetKey []byte
	hops      int
	pool      int
	addr      string // для туннеля по адресу: адрес сервиса ....b32.kitezh; тогда target и targetKey пусты
	port      int    // порт на адресе сервиса (для туннеля по адресу)
}

// serviceCfg - одна строка service: порт на адресе сервиса и локальный адрес, куда вести соединения.
// Адрес задаёт файл ключа key: сколько разных key, столько и адресов b32
type serviceCfg struct {
	port   int    // виртуальный порт на адресе, 1-65535
	local  string // ip:порт локального сервиса
	name   string // необязательное имя, одно слово
	key    string // имя файла ключа рядом с node.conf; пусто при разборе = service.key
	hops   int    // длина туннеля сервиса (1-6); у записей одного key одинаковая
	points int    // сколько точек входа держать (1-hsMaxPoints); у записей одного key одинаковое
}

const (
	defaultServicePort = 80 // порт на адресе, если не указан
	maxServices        = 16 // записей service всего
	maxServiceKeys     = 8  // разных адресов (файлов key) на узел
	hsDefaultPoints    = 3  // точек входа по умолчанию
	serviceKeyFile     = "service.key"
)

// nodeConfig - что узел берёт из файла. Формат: директива и параметры через пробел,
// # начинает комментарий, tunnel можно повторять, остальное один раз
type nodeConfig struct {
	listen   string                  // где слушать; пусто = узел только клиент
	key      string                  // файл приватного ключа
	peers    string                  // файл пиров (bootstrap + найденные)
	announce string                  // внешний ip:порт, который публикуем; "auto" = узел сам определяет, виден ли он из интернета; пусто = не анонсируемся
	allow    map[netip.AddrPort]bool // как -allow у релея
	shape    string                  // как -shape
	web      string                  // где слушает веб-панель (только loopback); пусто = выключена
	tunnels  []tunnelCfg
	services []serviceCfg // порты на адресе сервиса

	serviceHops int // длина цепочки сервиса до точки входа (1-6); 0 = по умолчанию

	noTransit bool // transit off: узел не слушает и не принимает чужой трафик (раздел 5.7)
}

func loadConfig(path string) (*nodeConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &nodeConfig{key: "node.key", web: defaultWeb}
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
		case "listen", "key", "peers", "announce", "allow", "shape", "web", "servicehops", "transit":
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

// fillService подставляет то, что не указано в строке service: общий service.key,
// длину из servicehops (или hsDefaultHops), точки входа по умолчанию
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

// checkKeyFileName: имя файла ключа адреса - только имя, без путей: буквы, цифры, '.', '_', '-', в конце .key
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

// listenAddr: где узел реально слушает. При transit off пусто: порт для приёма игнорируется
func (c *nodeConfig) listenAddr() string {
	if c.noTransit {
		return ""
	}
	return c.listen
}

// announce auto: узел сам проверяет у пиров, открыт ли его порт, и публикует адрес только если открыт
const announceAuto = "auto"

// адрес веб-панели по умолчанию
const defaultWeb = "127.0.0.1:7575"

// normalizeWeb проверяет адрес веб-панели: "off" выключает, иначе только loopback-адрес с портом.
// У панели есть доступ к настройкам узла, поэтому наружу она не слушает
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

// splitTunnelAddr делит "адрес[:порт]" на адрес сервиса и порт (без порта = 80) и проверяет адрес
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

// разбор необязательных hops=N и pool=N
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

// локальный адрес туннеля: "1080" или "ip:порт"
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

// tunnel локальный_порт адрес.b32.kitezh[:порт] [hops=N] [pool=N]
// Старый формат: tunnel локальный_ip:порт цель_ip:порт ключ_цели [hops=N] [pool=N]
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

	// по адресу: два слова, либо дальше идут только hops=/pool= (у ключа знака = нет)
	if len(a) == 2 || strings.Contains(a[2], "=") || strings.Contains(a[1], hsSuffix) {
		host, port, err := splitTunnelAddr(a[1])
		if err != nil {
			return t, fmt.Errorf("tunnel: %v", err)
		}
		t.addr, t.port = host, port
		return t, parseTunnelOpts(&t, a[2:])
	}

	if strings.HasPrefix(a[1], "@") {
		return t, errors.New("tunnel: @ip:порт убран, узел сам выбирает шлюзы; укажи адрес сервиса .b32.kitezh")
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

// checkServiceName: имя сервиса - одно слово из букв, цифр, '-', '_' и '.', не длиннее 32 знаков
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

// service порт локальный_ip:порт [name=слово] [key=файл_ключа] [hops=N] [points=N]
// порт - виртуальный порт на адресе сервиса; локальный адрес - куда вести соединения;
// key - файл ключа (свой файл = свой адрес b32); hops - длина туннеля 1-6; points - точек входа 1-hsMaxPoints.
// Не указанное остаётся нулём и заполняется в loadConfig (fillService)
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
