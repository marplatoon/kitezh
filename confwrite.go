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
		case cfg.announce != "":
			return errors.New("announce без listen: публиковать нечего")
		case cfg.allow != nil:
			return errors.New("allow без listen: ограничивать некого")
		case cfg.forward != "" && cfg.via == "":
			return errors.New("forward без listen и без via: потоки некому принимать")
		}
	}
	if cfg.via != "" && cfg.peers == "" {
		return errors.New("via без peers: ключ релея-посредника берётся из файла пиров")
	}
	return nil
}

// Формирует директивы конфига, кроме tunnel
func formatSettings(c *nodeConfig) string {
	var b strings.Builder
	w := func(name, v string) {
		if v != "" {
			fmt.Fprintf(&b, "%-9s %s\n", name, v)
		}
	}
	w("listen", c.listen)
	w("key", c.key)
	w("peers", c.peers)
	w("announce", c.announce)
	w("via", c.via)
	if len(c.allow) > 0 {
		list := make([]string, 0, len(c.allow))
		for ap := range c.allow {
			list = append(list, ap.String())
		}
		sort.Strings(list)
		w("allow", strings.Join(list, ","))
	}
	w("forward", c.forward)
	w("shape", c.shape)
	return b.String()
}

func formatTunnel(t tunnelCfg) string {
	target := t.target
	if t.viaAddr != "" {
		target = "@" + t.viaAddr
	}
	return fmt.Sprintf("tunnel    %s %s %x hops=%d pool=%d\n", t.local, target, t.targetKey, t.hops, t.pool)
}

func formatConfig(c *nodeConfig) string {
	var b strings.Builder
	b.WriteString("# Конфигурация Kitezh. При сохранении из панели комментарии будут удалены.\n")
	b.WriteString(formatSettings(c))
	for _, t := range c.tunnels {
		b.WriteString(formatTunnel(t))
	}
	return b.String()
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
