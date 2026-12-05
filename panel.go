package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	panelConfPath = "node.conf"
	logKeep       = 500 // сколько строк журнала держим в памяти
	peerShow      = 30  // сколько пиров показываем списком
)

// --- журнал: всё, что узел печатает через fmt.Println, уходит сюда, а не на экран ---

type logRing struct {
	mu    sync.Mutex
	lines []string
	sub   chan string
}

func (l *logRing) add(s string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, s)
	if len(l.lines) > logKeep {
		l.lines = l.lines[len(l.lines)-logKeep:]
	}
	if l.sub != nil {
		select {
		case l.sub <- s:
		default:
		}
	}
}

func (l *logRing) tail(n int) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.lines) < n {
		n = len(l.lines)
	}
	return append([]string(nil), l.lines[len(l.lines)-n:]...)
}

func (l *logRing) subscribe() chan string {
	ch := make(chan string, 256)
	l.mu.Lock()
	l.sub = ch
	l.mu.Unlock()
	return ch
}

func (l *logRing) unsubscribe() {
	l.mu.Lock()
	l.sub = nil
	l.mu.Unlock()
}

// captureStdout подменяет os.Stdout трубой: логи узла иначе перебивали бы меню.
// Возвращает настоящий stdout, им пишет сама панель
func captureStdout(ring *logRing) (*os.File, error) {
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	os.Stdout = w
	go func() {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			ring.add(time.Now().Format("15:04:05") + "  " + strings.TrimRight(sc.Text(), "\r"))
		}
		io.Copy(io.Discard, r) // слишком длинная строка не должна подвесить писателей
	}()
	return orig, nil
}

// --- панель ---

type panel struct {
	out  *os.File
	in   *bufio.Reader
	ring *logRing
	n    *node
	conf string
	edit *nodeConfig // что лежит в конфиге; узел при запуске прочёл то же самое
	abs  string      // полный путь к конфигу, чтобы было видно, какой файл читается
	eof  bool
}

// runPanel - запуск без аргументов: поднимает узел из node.conf и открывает меню
func runPanel() {
	ring := &logRing{}
	orig, err := captureStdout(ring)
	if err != nil {
		fmt.Println("Ошибка:", err)
		return
	}
	p := &panel{out: orig, in: bufio.NewReader(os.Stdin), ring: ring, conf: panelConfPath}
	if err := p.boot(); err != nil {
		p.say("")
		p.say("Не удалось запустить узел: %v", err)
		for _, l := range ring.tail(15) {
			p.say("  %s", l)
		}
		p.say("Исправь %s вручную и запусти снова.", p.conf)
		p.ask("Нажми Enter, чтобы закрыть...")
		os.Exit(1)
	}
	p.mainMenu()
}

func (p *panel) boot() error {
	p.say("Kitezh: запуск узла...")
	p.abs = p.conf
	if a, err := filepath.Abs(p.conf); err == nil {
		p.abs = a
	}
	first := false
	cfg, err := loadConfig(p.conf)
	if err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		first = true
		cfg = &nodeConfig{key: "node.key", peers: "peers.txt"}
		if err := saveConfig(p.conf, cfg); err != nil {
			return err
		}
	}
	if cfg.peers == "" {
		cfg.peers = "peers.txt"
		if err := saveConfig(p.conf, cfg); err != nil {
			return err
		}
	}
	if err := ensurePeersFile(cfg.peers); err != nil {
		return err
	}
	n, err := startNode(p.conf)
	if err != nil {
		return err
	}
	p.n = n
	if p.edit, err = loadConfig(p.conf); err != nil {
		return err
	}
	if first {
		p.say("Создан %s (ключ узла: %s).", p.conf, cfg.key)
	}
	if len(n.bootstrapList()) == 0 {
		p.say("Список пиров пуст. Для начала добавь хотя бы одного: «Пиры» -> «Добавить».")
	}
	return nil
}

// --- ввод и вывод ---

func (p *panel) say(format string, a ...any) {
	fmt.Fprintf(p.out, format+"\n", a...)
}

// readLine читает строку; конец ввода даёт "0" (везде это «назад») и взводит eof
func (p *panel) readLine() string {
	line, err := p.in.ReadString('\n')
	if err != nil && line == "" {
		p.eof = true
		return "0"
	}
	return strings.TrimSpace(line)
}

func (p *panel) ask(prompt string) string {
	fmt.Fprint(p.out, prompt+" ")
	return p.readLine()
}

func (p *panel) askDef(prompt, def string) string {
	s := p.ask(fmt.Sprintf("%s [%s]:", prompt, def))
	if s == "" || p.eof {
		return def
	}
	return s
}

func (p *panel) yes(prompt string) bool {
	s := strings.ToLower(p.ask(prompt + " (д/н):"))
	return s == "д" || s == "да" || s == "y" || s == "yes"
}

func shortKey(b []byte) string {
	h := hex.EncodeToString(b)
	if len(h) <= 14 {
		return h
	}
	return h[:8] + "…" + h[len(h)-6:]
}

func orDash(s string) string {
	if s == "" {
		return "нет"
	}
	return s
}

func describeMode(c *nodeConfig) string {
	switch {
	case c.listen != "" && c.announce != "":
		return fmt.Sprintf("публичный узел (слушает %s, анонс %s)", c.listen, c.announce)
	case c.listen != "":
		return fmt.Sprintf("слушает %s, себя не публикует", c.listen)
	case c.via != "":
		return "за NAT, слушатель на релее " + c.via
	default:
		return "только клиент"
	}
}

func tunnelTarget(t tunnelCfg) string {
	if t.viaAddr != "" {
		return "@" + t.viaAddr
	}
	return t.target
}

// режим и прочие настройки узла читаются при старте: если в конфиге другое, ждёт перезапуска
func (p *panel) settingsDiffer() bool {
	return formatSettings(p.edit) != formatSettings(p.n.cfg)
}

// --- главное меню ---

func (p *panel) status() {
	n := p.n
	p.say("")
	p.say("══════════ Kitezh (панель, сборка 2) ══════════")
	p.say("Конфиг: %s", p.abs)
	p.say("Ключ: %s", shortKey(n.kp.Public))
	p.say("Режим: %s", describeMode(n.cfg))
	p.say("Пиров в таблице: %d   Туннелей запущено: %d", len(n.rt.all()), n.tunnelCount())
	if p.settingsDiffer() {
		p.say("! Изменения режима сохранены и применятся после перезапуска программы")
	}
}

func (p *panel) mainMenu() {
	for !p.eof {
		p.status()
		p.say("  1. Туннели")
		p.say("  2. Пиры")
		p.say("  3. Режим узла (публичный / за NAT / только клиент)")
		p.say("  4. Моя визитка")
		p.say("  5. Журнал")
		p.say("  0. Выход")
		switch p.ask("Выбор:") {
		case "1":
			p.tunnelsMenu()
		case "2":
			p.peersMenu()
		case "3":
			p.modeMenu()
		case "4":
			p.cardInfo()
		case "5":
			p.logMenu()
		case "0":
			if p.confirmExit() {
				return
			}
		}
	}
}

func (p *panel) confirmExit() bool {
	if p.settingsDiffer() {
		p.say("Режим узла изменён: новые настройки применятся при следующем запуске.")
	}
	return p.yes("Выйти? Узел и все туннели остановятся.")
}

// --- туннели ---

func (p *panel) tunnelsMenu() {
	for !p.eof {
		p.say("")
		p.say("── Туннели (применяются сразу, перезапуск не нужен) ──")
		if len(p.edit.tunnels) == 0 {
			p.say("  Туннелей пока нет.")
		}
		for i, t := range p.edit.tunnels {
			state := "не запущен (причина в журнале)"
			if tr := p.n.findTunnel(t.local); tr != nil {
				state = fmt.Sprintf("цепочек %d/%d", tr.pool.liveCount(), t.pool)
			}
			p.say("  %d) %s -> %s  ключ %s  hops=%d  %s", i+1, t.local, tunnelTarget(t), shortKey(t.targetKey), t.hops, state)
		}
		p.say("  1. Добавить   2. Удалить   3. Запустить остановленный   0. Назад")
		switch p.ask("Выбор:") {
		case "1":
			p.addTunnel()
		case "2":
			p.removeTunnel()
		case "3":
			p.restartTunnel()
		case "0":
			return
		}
	}
}

func (p *panel) freeLocal() string {
	for port := 1080; port < 1180; port++ {
		addr := "127.0.0.1:" + strconv.Itoa(port)
		taken := false
		for _, t := range p.edit.tunnels {
			if t.local == addr {
				taken = true
			}
		}
		if !taken {
			return addr
		}
	}
	return "127.0.0.1:1080"
}

func (p *panel) addTunnel() {
	p.say("")
	p.say("Новый туннель: локальный порт станет TCP-потоком до цели через цепочку релеев.")
	local := p.askDef("Локальный адрес (0 - отмена)", p.freeLocal())
	if local == "0" {
		return
	}
	if _, err := strconv.Atoi(local); err == nil {
		local = "127.0.0.1:" + local
	}
	if ap, err := netip.ParseAddrPort(local); err == nil && !ap.Addr().IsLoopback() {
		p.say("Внимание: %s не loopback, до этого порта дотянутся другие машины.", local)
	}

	p.say("Вставь визитку цели: «ip:порт ключ». Если цель за NAT - только её ключ.")
	card := p.ask("Визитка (0 - отмена):")
	if card == "" || card == "0" {
		p.say("Отменено.")
		return
	}
	var target, keyHex string
	switch f := strings.Fields(card); len(f) {
	case 2:
		target, keyHex = f[0], f[1]
	case 1:
		keyHex = f[0]
		via, ok := p.pickRelay("Цель за NAT: на каком релее она сидит слушателем?")
		if !ok {
			return
		}
		target = "@" + via
	default:
		p.say("Не понял визитку: нужно «ip:порт ключ» или только ключ.")
		return
	}
	hops := p.askDef("Сколько хопов в цепочке", "2")
	pool := p.askDef("Сколько цепочек держать наготове", "3")

	t, err := parseTunnel([]string{local, target, keyHex, "hops=" + hops, "pool=" + pool})
	if err != nil {
		p.say("Ошибка: %v", err)
		return
	}
	if _, err := p.n.addTunnel(t); err != nil {
		p.say("Не вышло: %v", err)
		return
	}
	p.edit.tunnels = append(p.edit.tunnels, t)
	if err := saveConfig(p.conf, p.edit); err != nil {
		p.say("Туннель работает, но в %s не записался: %v", p.conf, err)
		return
	}
	p.say("Готово: %s -> %s. Туннель сохранён и поднимется при следующем запуске.", t.local, tunnelTarget(t))
	if have := len(p.n.rt.all()); have < t.hops {
		p.say("В таблице пока %d пиров, а хопов %d: цепочка построится, когда пиров хватит.", have, t.hops)
	}
}

func (p *panel) pickTunnel(prompt string) (tunnelCfg, bool) {
	if len(p.edit.tunnels) == 0 {
		p.say("Туннелей нет.")
		return tunnelCfg{}, false
	}
	i, err := strconv.Atoi(p.ask(prompt + " (0 - отмена):"))
	if err != nil || i < 0 || i > len(p.edit.tunnels) {
		p.say("Нет такого номера.")
		return tunnelCfg{}, false
	}
	if i == 0 {
		return tunnelCfg{}, false
	}
	return p.edit.tunnels[i-1], true
}

func (p *panel) removeTunnel() {
	t, ok := p.pickTunnel("Номер туннеля для удаления")
	if !ok {
		return
	}
	if !p.yes(fmt.Sprintf("Удалить туннель %s?", t.local)) {
		return
	}
	p.n.stopTunnel(t.local)
	var keep []tunnelCfg
	for _, x := range p.edit.tunnels {
		if x.local != t.local {
			keep = append(keep, x)
		}
	}
	p.edit.tunnels = keep
	if err := saveConfig(p.conf, p.edit); err != nil {
		p.say("Туннель остановлен, но из %s не убрался: %v", p.conf, err)
		return
	}
	p.say("Удалён.")
}

func (p *panel) restartTunnel() {
	t, ok := p.pickTunnel("Номер туннеля для запуска")
	if !ok {
		return
	}
	if p.n.findTunnel(t.local) != nil {
		p.say("Он уже запущен.")
		return
	}
	if _, err := p.n.addTunnel(t); err != nil {
		p.say("Не вышло: %v", err)
		return
	}
	p.say("Запущен.")
}

// --- пиры ---

// allPeers: сначала bootstrap, потом найденные
func (p *panel) allPeers() []relayHop {
	seen := map[string]bool{}
	var out []relayHop
	for _, h := range p.n.bootstrapList() {
		seen[h.addr] = true
		out = append(out, h)
	}
	var rest []relayHop
	for _, d := range p.n.rt.all() {
		if !seen[d.addr] {
			seen[d.addr] = true
			rest = append(rest, relayHop{addr: d.addr, key: d.key})
		}
	}
	sort.Slice(rest, func(i, j int) bool { return rest[i].addr < rest[j].addr })
	return append(out, rest...)
}

func (p *panel) showPeers() {
	boot := p.n.bootstrapList()
	isBoot := map[string]bool{}
	for _, h := range boot {
		isBoot[h.addr] = true
	}
	all := p.allPeers()
	p.say("Пиры: bootstrap %d, всего в списке %d", len(boot), len(all))
	for i, h := range all {
		if i >= peerShow {
			p.say("  ... и ещё %d", len(all)-peerShow)
			break
		}
		kind := "найден"
		if isBoot[h.addr] {
			kind = "bootstrap"
		}
		p.say("  %2d) %-22s %s  %s", i+1, h.addr, shortKey(h.key), kind)
	}
}

// pickRelay даёт выбрать пира из списка или ввести его адрес (он обязан быть в таблице: ключ берём оттуда)
func (p *panel) pickRelay(prompt string) (string, bool) {
	peers := p.allPeers()
	if len(peers) == 0 {
		p.say("Список пиров пуст: сначала добавь пира («Пиры» -> «Добавить»).")
		return "", false
	}
	p.say("%s", prompt)
	for i, h := range peers {
		if i >= peerShow {
			p.say("  ... и ещё %d (можно ввести адрес)", len(peers)-peerShow)
			break
		}
		p.say("  %2d) %-22s %s", i+1, h.addr, shortKey(h.key))
	}
	s := p.ask("Номер или ip:порт (0 - отмена):")
	if s == "" || s == "0" {
		return "", false
	}
	if i, err := strconv.Atoi(s); err == nil {
		if i < 1 || i > len(peers) {
			p.say("Нет такого номера.")
			return "", false
		}
		return peers[i-1].addr, true
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		p.say("Нужен номер или ip:порт.")
		return "", false
	}
	if _, ok := p.n.findPeer(ap.String()); !ok {
		p.say("Релея %s нет в таблице пиров. Сначала добавь его: «Пиры» -> «Добавить».", ap)
		return "", false
	}
	return ap.String(), true
}

func (p *panel) peersMenu() {
	for !p.eof {
		p.say("")
		p.say("── Пиры ──")
		p.showPeers()
		p.say("  1. Добавить   2. Удалить bootstrap-пира   3. Проверить доступность   4. Reseed   0. Назад")
		switch p.ask("Выбор:") {
		case "1":
			p.addPeer()
		case "2":
			p.removePeer()
		case "3":
			p.checkPeers()
		case "4":
			p.say("Reseed (автоматическая загрузка стартового списка пиров) ещё не сделан. Пока добавляй пиров вручную.")
		case "0":
			return
		}
	}
}

func (p *panel) addPeer() {
	p.say("Вставь визитку пира: «ip:порт ключ».")
	s := p.ask("Визитка (0 - отмена):")
	if s == "" || s == "0" {
		return
	}
	hops, err := parsePeerLines(s, "ввод")
	if err != nil {
		p.say("Ошибка: %v", err)
		return
	}
	if len(hops) != 1 {
		p.say("Нужна ровно одна визитка.")
		return
	}
	h := hops[0]
	for _, x := range p.n.bootstrapList() {
		if x.addr == h.addr {
			p.say("%s уже в bootstrap.", h.addr)
			return
		}
	}
	if err := addBootstrapPeer(p.n.cfg.peers, h); err != nil {
		p.say("Не записалось в %s: %v", p.n.cfg.peers, err)
		return
	}
	p.n.addBootstrap(h)
	p.say("Добавлен: %s. Узел использует его сразу.", h.addr)
}

func (p *panel) removePeer() {
	boot := p.n.bootstrapList()
	if len(boot) == 0 {
		p.say("Bootstrap-пиров нет.")
		return
	}
	for i, h := range boot {
		p.say("  %d) %s  %s", i+1, h.addr, shortKey(h.key))
	}
	i, err := strconv.Atoi(p.ask("Номер для удаления (0 - отмена):"))
	if err != nil || i < 0 || i > len(boot) {
		p.say("Нет такого номера.")
		return
	}
	if i == 0 {
		return
	}
	h := boot[i-1]
	if !p.yes(fmt.Sprintf("Убрать %s из bootstrap?", h.addr)) {
		return
	}
	if _, err := removeBootstrapPeer(p.n.cfg.peers, h.addr); err != nil {
		p.say("Не записалось в %s: %v", p.n.cfg.peers, err)
		return
	}
	p.n.removeBootstrap(h.addr)
	p.say("Убран.")
}

func (p *panel) checkPeers() {
	peers := p.allPeers()
	if len(peers) == 0 {
		p.say("Пиров нет.")
		return
	}
	if len(peers) > peerShow {
		peers = peers[:peerShow]
	}
	p.say("Проверяю TCP-доступность (%d пиров, до 3 с на каждого)...", len(peers))
	res := make([]string, len(peers))
	var wg sync.WaitGroup
	for i, h := range peers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			t0 := time.Now()
			c, err := net.DialTimeout("tcp", h.addr, 3*time.Second)
			if err != nil {
				res[i] = "недоступен"
				return
			}
			c.Close()
			res[i] = fmt.Sprintf("доступен, %d мс", time.Since(t0).Milliseconds())
		}()
	}
	wg.Wait()
	for i, h := range peers {
		p.say("  %-22s %s", h.addr, res[i])
	}
	p.say("Это только TCP-соединение: ключ и протокол не проверяются.")
}

// --- режим узла: всё это читается при старте, поэтому правим конфиг и ждём перезапуска ---

// change применяет правку к копии конфига, проверяет и сохраняет
func (p *panel) change(mut func(c *nodeConfig) error) {
	c := *p.edit
	if err := mut(&c); err != nil {
		p.say("Ошибка: %v", err)
		return
	}
	if err := checkConfig(&c); err != nil {
		p.say("Так нельзя: %v", err)
		return
	}
	if err := saveConfig(p.conf, &c); err != nil {
		p.say("Не записалось в %s: %v", p.conf, err)
		return
	}
	p.edit = &c
	p.say("Сохранено. Применится после перезапуска программы.")
}

func (p *panel) modeMenu() {
	for !p.eof {
		allow := "открытый релей"
		if len(p.edit.allow) > 0 {
			allow = fmt.Sprintf("только %d целей", len(p.edit.allow))
		}
		shape := "встроенный"
		if p.edit.shape != "" {
			shape = p.edit.shape
		}
		p.say("")
		p.say("── Режим узла (изменения применяются после перезапуска) ──")
		p.say("Сейчас работает: %s", describeMode(p.n.cfg))
		if p.settingsDiffer() {
			p.say("В конфиге записано: %s", describeMode(p.edit))
		}
		p.say("  1. Публичный узел / релей (есть белый IP и открытый порт)")
		p.say("  2. Узел за NAT (слушать через чужой релей)")
		p.say("  3. Только клиент")
		p.say("  4. Цели релея (allow): %s", allow)
		p.say("  5. Сервис за узлом (forward): %s", orDash(p.edit.forward))
		p.say("  6. Форма TLS-записей (shape): %s", shape)
		p.say("  0. Назад")
		switch p.ask("Выбор:") {
		case "1":
			p.setPublic()
		case "2":
			p.setNAT()
		case "3":
			p.change(func(c *nodeConfig) error {
				c.listen, c.announce, c.via, c.forward, c.allow = "", "", "", "", nil
				return nil
			})
		case "4":
			p.setAllow()
		case "5":
			p.setForward()
		case "6":
			p.setShape()
		case "0":
			return
		}
	}
}

func (p *panel) setPublic() {
	listen := p.askDef("Порт, на котором слушать", ":9000")
	if _, err := strconv.Atoi(listen); err == nil {
		listen = ":" + listen
	}
	ann := p.ask("Внешний ip:порт для публикации в сети (Enter - не публиковать):")
	p.change(func(c *nodeConfig) error {
		if err := c.setOne("listen", listen); err != nil {
			return err
		}
		c.announce, c.via = "", ""
		if ann != "" {
			return c.setOne("announce", ann)
		}
		return nil
	})
}

func (p *panel) setNAT() {
	via, ok := p.pickRelay("Выбери релей-посредника (публичный узел из списка пиров):")
	if !ok {
		return
	}
	p.change(func(c *nodeConfig) error {
		c.listen, c.announce, c.allow = "", "", nil
		return c.setOne("via", via)
	})
}

func (p *panel) setAllow() {
	v := p.ask("Цели через запятую (ip:порт,ip:порт). Пусто - открытый релей, 0 - отмена:")
	if v == "0" {
		return
	}
	p.change(func(c *nodeConfig) error {
		if v == "" {
			c.allow = nil
			return nil
		}
		return c.setOne("allow", v)
	})
}

func (p *panel) setForward() {
	v := p.ask("ip:порт локального сервиса, куда вести потоки. Пусто - выключить, 0 - отмена:")
	if v == "0" {
		return
	}
	p.change(func(c *nodeConfig) error {
		if v == "" {
			c.forward = ""
			return nil
		}
		return c.setOne("forward", v)
	})
}

func (p *panel) setShape() {
	v := p.ask("Профиль: пусто - встроенный, off - выключить, иначе путь к файлу (0 - отмена):")
	if v == "0" {
		return
	}
	if v != "" {
		if _, err := loadShape(v); err != nil {
			p.say("Ошибка: %v", err)
			return
		}
	}
	p.change(func(c *nodeConfig) error {
		c.shape = v
		return nil
	})
}

// --- визитка и журнал ---

func (p *panel) cardInfo() {
	n := p.n
	key := hex.EncodeToString(n.kp.Public)
	p.say("")
	p.say("── Моя визитка ──")
	p.say("Публичный ключ: %s", key)
	switch {
	case n.cfg.announce != "":
		p.say("Визитка для других («Пиры» -> «Добавить» и «Туннели» -> «Добавить»):")
		p.say("  %s %s", n.cfg.announce, key)
	case n.cfg.via != "":
		p.say("Узел за NAT: другим нужен только ключ (в «Туннели» -> «Добавить» его вставляют одним).")
		p.say("Релей-посредник: %s, он должен быть и у них в списке пиров.", n.cfg.via)
	default:
		p.say("Узел себя не публикует (нет announce). Чтобы тебя нашли, настрой «Режим узла».")
	}
	if sk, err := loadService(filepath.Join(filepath.Dir(p.abs), "service.key")); err == nil {
		p.say("Адрес скрытого сервиса: %s", hsAddress(sk.edPub))
	}
}

func (p *panel) logMenu() {
	for !p.eof {
		p.say("")
		p.say("── Журнал ──")
		p.say("  1. Последние 30 строк   2. Следить в реальном времени (Enter - выйти)   0. Назад")
		switch p.ask("Выбор:") {
		case "1":
			for _, l := range p.ring.tail(30) {
				p.say("%s", l)
			}
		case "2":
			p.follow()
		case "0":
			return
		}
	}
}

func (p *panel) follow() {
	for _, l := range p.ring.tail(10) {
		p.say("%s", l)
	}
	p.say("--- журнал в реальном времени, Enter - выйти ---")
	ch := p.ring.subscribe()
	stop := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for {
			select {
			case l := <-ch:
				fmt.Fprintln(p.out, l)
			case <-stop:
				return
			}
		}
	}()
	p.readLine()
	close(stop)
	<-finished
	p.ring.unsubscribe()
}
