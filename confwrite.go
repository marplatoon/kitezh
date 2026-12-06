package main

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
)

// Защищает файл пиров от одновременной записи узлом и панелью
var peersFileMu sync.Mutex

// Проверяет сочетания настроек, которые нельзя проверить по отдельности
func checkConfig(cfg *nodeConfig) error {
	if cfg.listen == "" {
		switch {
		case cfg.announce != "" && cfg.announce != announceAuto:
			return errors.New("announce ip:порт без listen: публиковать нечего (announce auto без listen можно, он ничего не делает)")
		case cfg.allow != nil:
			return errors.New("allow без listen: ограничивать некого")
		}
	}
	if cfg.web != "" {
		if _, err := normalizeWeb(cfg.web); err != nil {
			return err
		}
	}
	if len(cfg.services) > maxServices {
		return fmt.Errorf("строк service может быть не больше %d", maxServices)
	}
	type group struct {
		hops, points int
		ports        map[int]bool
	}
	groups := map[string]*group{}
	for _, sv := range cfg.services {
		if sv.hops < 1 || sv.hops > 6 || sv.points < 1 || sv.points > hsMaxPoints {
			return fmt.Errorf("service %d: hops 1-6 и points 1-%d", sv.port, hsMaxPoints)
		}
		if sv.key == cfg.key {
			return fmt.Errorf("service: файл %s это ключ узла (директива key), для адреса нужен другой, например service-2.key", sv.key)
		}
		g := groups[sv.key]
		if g == nil {
			if len(groups) >= maxServiceKeys {
				return fmt.Errorf("разных адресов (файлов key) может быть не больше %d", maxServiceKeys)
			}
			g = &group{hops: sv.hops, points: sv.points, ports: map[int]bool{}}
			groups[sv.key] = g
		} else if g.hops != sv.hops || g.points != sv.points {
			return fmt.Errorf("service: у записей с key=%s разные hops или points, а у одного адреса они должны совпадать", sv.key)
		}
		if g.ports[sv.port] {
			return fmt.Errorf("service: порт %d указан дважды на адресе key=%s", sv.port, sv.key)
		}
		g.ports[sv.port] = true
	}
	return nil
}

// commitConfig применяет правку к копии base, проверяет и сохраняет в path.
// Общий путь для консольной и веб-панели, чтобы правила не расходились
func commitConfig(path string, base *nodeConfig, mut func(c *nodeConfig) error) (*nodeConfig, error) {
	c := *base
	c.tunnels = append([]tunnelCfg(nil), base.tunnels...)
	c.services = append([]serviceCfg(nil), base.services...)
	if err := mut(&c); err != nil {
		return nil, err
	}
	if err := checkConfig(&c); err != nil {
		return nil, fmt.Errorf("так нельзя: %v", err)
	}
	if err := saveConfig(path, &c); err != nil {
		return nil, fmt.Errorf("не записалось в %s: %v", path, err)
	}
	return &c, nil
}

// confDirective - одна директива полного конфига: имя, пояснение (строки идут в файл с "# ")
// и пример значения. Пока директива не задана, в файле стоит закомментированная строка с примером.
// Пустое пояснение значит "продолжение предыдущего блока": пустой строки и комментария перед ней нет.
// По этой таблице formatConfig пишет файл, а formatSettings сравнивает настройки
type confDirective struct {
	name    string
	help    []string
	example string
}

// Одиночные директивы, в порядке файла
var confTable = []confDirective{
	{"transit", []string{
		"Транзит: on (принимать чужой трафик, если задан порт для приёма) или off (не слушать порт,",
		"не публиковаться и не быть узлом чужих цепочек). Свои серверные и клиентские туннели работают при любом значении.",
	}, "on"},
	{"listen", []string{
		"Порт для приёма: нужен тем, у кого он открыт из интернета и кто хочет помогать сети.",
	}, ":9000"},
	{"announce", []string{
		"Публикация узла в сети: auto (проверить достижимость и опубликоваться, если порт открыт),",
		"ip:порт (вручную) или убрать строку (не публиковать). Без listen ничего не делает.",
	}, "auto"},
	{"allow", []string{
		"Куда можно ходить через этот узел (ip:порт через запятую); без строки без ограничений.",
	}, "203.0.113.5:80"},
	{"key", []string{
		"Файл секретного ключа узла и файл списка пиров.",
	}, "node.key"},
	{"peers", nil, "peers.txt"},
	{"shape", []string{
		"Форма TLS-записей: off выключает, иначе путь к файлу.",
	}, "off"},
	{"servicehops", []string{
		"Длина серверного туннеля по умолчанию: сколько узлов между тобой и сетью (1-6). У каждого туннеля можно задать свою (hops=).",
	}, "2"},
	{"web", []string{
		"Адрес веб-консоли (только этот компьютер) или off.",
	}, "127.0.0.1:7575"},
}

// Повторяемые директивы: пояснение и пример, затем настоящие строки
var confServiceDoc = confDirective{"service", []string{
	"Серверные туннели: service ПОРТ_НА_АДРЕСЕ ip:порт [name=слово] [key=файл_ключа] [hops=N] [points=N]",
	"Свой key = свой адрес b32; без key используется общий service.key.",
}, "80 127.0.0.1:8000 name=сайт key=service-2.key hops=2 points=3"}

var confTunnelDoc = confDirective{"tunnel", []string{
	"Клиентские туннели: tunnel ЛОКАЛЬНЫЙ_ПОРТ адрес.b32.kitezh[:порт] [hops=N] [pool=N]",
}, "1080 xxxxxxxx.b32.kitezh:80 hops=2 pool=3"}

// settingValue - значение одиночной директивы для файла; пусто = не задана (пишется примером).
// servicehops пишется всегда числом (0 = hsDefaultHops), web всегда (выключена = off),
// чтобы разница между "не задано" и "задано по умолчанию" не давала ложного "нужен перезапуск"
func settingValue(c *nodeConfig, name string) string {
	switch name {
	case "listen":
		return c.listen
	case "announce":
		return c.announce
	case "allow":
		list := make([]string, 0, len(c.allow))
		for ap := range c.allow {
			list = append(list, ap.String())
		}
		sort.Strings(list)
		return strings.Join(list, ",")
	case "key":
		return c.key
	case "peers":
		return c.peers
	case "shape":
		return c.shape
	case "servicehops":
		if c.serviceHops == 0 {
			return fmt.Sprint(hsDefaultHops)
		}
		return fmt.Sprint(c.serviceHops)
	case "transit":
		if c.noTransit {
			return "off"
		}
		return "on"
	case "web":
		if c.web == "" {
			return "off"
		}
		return c.web
	}
	return ""
}

// Формирует активные одиночные директивы без пояснений: по ним решаем, нужен ли перезапуск
func formatSettings(c *nodeConfig) string {
	var b strings.Builder
	for _, d := range confTable {
		if v := settingValue(c, d.name); v != "" {
			b.WriteString(d.name + " " + v + "\n")
		}
	}
	return b.String()
}

func formatTunnel(t tunnelCfg) string {
	if t.addr != "" {
		return fmt.Sprintf("tunnel %s %s:%d hops=%d pool=%d\n", t.local, t.addr, t.port, t.hops, t.pool)
	}
	return fmt.Sprintf("tunnel %s %s %x hops=%d pool=%d\n", t.local, t.target, t.targetKey, t.hops, t.pool)
}

func formatService(s serviceCfg) string {
	line := fmt.Sprintf("service %d %s", s.port, s.local)
	if s.name != "" {
		line += " name=" + s.name
	}
	key := s.key
	if key == "" {
		key = serviceKeyFile
	}
	line += " key=" + key
	if s.hops > 0 {
		line += fmt.Sprintf(" hops=%d", s.hops)
	}
	if s.points > 0 {
		line += fmt.Sprintf(" points=%d", s.points)
	}
	return line + "\n"
}

// Полный конфиг: все директивы с пояснениями, неиспользуемые закомментированным примером
func formatConfig(c *nodeConfig) string {
	var b strings.Builder
	b.WriteString("# Конфигурация Kitezh. Файл переписывается панелью, пояснения создаются автоматически.\n")
	for _, d := range confTable {
		if len(d.help) > 0 {
			b.WriteString("\n")
			for _, h := range d.help {
				b.WriteString("# " + h + "\n")
			}
		}
		if v := settingValue(c, d.name); v != "" {
			b.WriteString(d.name + " " + v + "\n")
		} else {
			b.WriteString("# " + d.name + " " + d.example + "\n")
		}
	}
	list := func(d confDirective) {
		b.WriteString("\n")
		for _, h := range d.help {
			b.WriteString("# " + h + "\n")
		}
		b.WriteString("# " + d.name + " " + d.example + "\n")
	}
	list(confServiceDoc)
	for _, sv := range c.services {
		b.WriteString(formatService(sv))
	}
	list(confTunnelDoc)
	for _, t := range c.tunnels {
		b.WriteString(formatTunnel(t))
	}
	return b.String()
}

// completeConfig приводит существующий node.conf к полному виду (раздел 5.8): если текст отличается
// от formatConfig(cfg), один раз переписывает файл, а прежний сохраняет как node.conf.bak
// (если копии ещё нет). Возвращает true, когда файл переписан. Строки концов и BOM при сравнении не считаются
func completeConfig(path string, cfg *nodeConfig) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	have := strings.ReplaceAll(strings.TrimPrefix(string(data), "\ufeff"), "\r\n", "\n")
	want := formatConfig(cfg)
	if have == want {
		return false, nil
	}
	bak := path + ".bak"
	if _, err := os.Stat(bak); errors.Is(err, os.ErrNotExist) {
		if err := os.WriteFile(bak, data, 0o644); err != nil {
			return false, fmt.Errorf("не сохранилась копия %s: %v", bak, err)
		}
	}
	if err := writeFileAtomic(path, want); err != nil {
		return false, err
	}
	return true, nil
}

// Сначала записывает временный файл, затем заменяет им исходный
func writeFileAtomic(path, text string) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(text), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func saveConfig(path string, c *nodeConfig) error {
	return writeFileAtomic(path, formatConfig(c))
}

// В ручном разделе файла пиров сохраняем исходный текст, включая комментарии

func readPeersFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	return string(data), nil
}

// Собирает ручной и автоматически сохранённый разделы файла пиров
func joinPeers(manual, learned string, has bool) string {
	var b strings.Builder
	if m := strings.TrimRight(manual, "\n"); m != "" {
		b.WriteString(m)
		b.WriteString("\n")
	}
	if has {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString(peersMarker + "\n")
		if l := strings.TrimRight(learned, "\n"); l != "" {
			b.WriteString(l)
			b.WriteString("\n")
		}
	}
	return b.String()
}

// Создаёт файл пиров с подсказкой, если файла ещё нет
func ensurePeersFile(path string) error {
	_, err := os.Stat(path)
	if err == nil {
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.WriteFile(path, []byte("# Bootstrap-пиры: по строке \"ip:порт ключ\". Ниже маркера нода хранит найденных сама.\n"), 0o644)
}

func addBootstrapPeer(path string, h relayHop) error {
	peersFileMu.Lock()
	defer peersFileMu.Unlock()
	data, err := readPeersFile(path)
	if err != nil {
		return err
	}
	manual, learned, has := splitPeers(data)
	m := strings.TrimRight(manual, "\n")
	if m != "" {
		m += "\n"
	}
	m += fmt.Sprintf("%s %x", h.addr, h.key)
	return writeFileAtomic(path, joinPeers(m, learned, has))
}

// Удаляет из ручного раздела записи с указанным адресом
func removeBootstrapPeer(path, addr string) (bool, error) {
	peersFileMu.Lock()
	defer peersFileMu.Unlock()
	data, err := readPeersFile(path)
	if err != nil {
		return false, err
	}
	manual, learned, has := splitPeers(data)
	var keep []string
	removed := false
	for _, line := range strings.Split(manual, "\n") {
		code := line
		if j := strings.IndexByte(code, '#'); j >= 0 {
			code = code[:j]
		}
		if f := strings.Fields(code); len(f) > 0 && f[0] == addr {
			removed = true
			continue
		}
		keep = append(keep, line)
	}
	if !removed {
		return false, nil
	}
	return true, writeFileAtomic(path, joinPeers(strings.Join(keep, "\n"), learned, has))
}
