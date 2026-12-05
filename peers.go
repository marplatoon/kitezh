package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"strings"
	"time"
)

// всё выше этой строки в файле - bootstrap, его пишет человек
// Всё ниже - найденные пиры, их пишет сама нода
const peersMarker = "# peers"

// как часто нода сохраняет найденных пиров в файл
const peersSaveEvery = 5 * time.Minute

// режем текст файла по маркеру. has=false - маркера нет, весь файл считаем ручным
func splitPeers(text string) (manual, learned string, has bool) {
	text = strings.TrimPrefix(text, "\ufeff") // BOM от блокнота
	text = strings.ReplaceAll(text, "\r\n", "\n")
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		if strings.TrimSpace(l) == peersMarker {
			return strings.Join(lines[:i], "\n"), strings.Join(lines[i+1:], "\n"), true
		}
	}
	return text, "", false
}

// parsePeerLines - строки "ip:порт hex-ключ", # и всё после него пропускаем.
// Правила те же, что были у релеев: только IP, ключ обязателен
func parsePeerLines(text, name string) ([]relayHop, error) {
	var hops []relayHop
	for i, line := range strings.Split(text, "\n") {
		if j := strings.IndexByte(line, '#'); j >= 0 {
			line = line[:j]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 2 {
			return nil, fmt.Errorf("%s, строка %d: нужно 'ip:порт ключ', а полей %d", name, i+1, len(fields))
		}
		ap, err := netip.ParseAddrPort(fields[0])
		if err != nil {
			return nil, fmt.Errorf("%s, строка %d: %q: нужен ip:порт, домены нельзя (%v)", name, i+1, fields[0], err)
		}
		key, err := hex.DecodeString(fields[1])
		if err != nil || len(key) != keySize {
			return nil, fmt.Errorf("%s, строка %d: ключ должен быть 64 hex-символа (32 байта)", name, i+1)
		}
		hops = append(hops, relayHop{addr: ap.String(), key: key})
	}
	return hops, nil
}

// loadPeers читает файл: bootstrap сверху, найденные ниже.
// Кривой bootstrap - ошибка (его писал человек). Кривые найденные не валят узел,
// их всё равно перепишет сама нода
func loadPeers(path string) (bootstrap, learned []relayHop, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	manual, found, _ := splitPeers(string(data))

	bootstrap, err = parsePeerLines(manual, path+" [bootstrap]")
	if err != nil {
		return nil, nil, err
	}
	l, lerr := parsePeerLines(found, path+" [найденные]")
	if lerr != nil {
		fmt.Println("Внимание: найденные пиры не прочитались, игнорирую:", lerr)
		return bootstrap, nil, nil
	}
	// тех, кто уже есть в bootstrap, второй раз не берём
	have := map[string]bool{}
	for _, h := range bootstrap {
		have[h.addr] = true
	}
	for _, h := range l {
		if !have[h.addr] {
			learned = append(learned, h)
		}
	}
	return bootstrap, learned, nil
}

// savePeers переписывает только раздел после маркера, всё выше остаётся как было.
// Пишем во временный файл и переименовываем, чтобы обрыв не оставил половину файла
func savePeers(path string, found []relayHop) error {
	peersFileMu.Lock()
	defer peersFileMu.Unlock()
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	manual, _, has := splitPeers(string(data))
	if !has && len(found) == 0 {
		return nil // писать нечего, файл не трогаем
	}
	manual = strings.TrimRight(manual, "\n")

	var b strings.Builder
	if manual != "" {
		b.WriteString(manual)
		b.WriteString("\n\n")
	}
	b.WriteString(peersMarker + "\n")
	for _, h := range found {
		fmt.Fprintf(&b, "%s %x\n", h.addr, h.key)
	}
	out := b.String()

	old := strings.ReplaceAll(strings.TrimPrefix(string(data), "\ufeff"), "\r\n", "\n")
	if out == old {
		return nil // ничего не изменилось
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(out), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// все пиры из таблицы
func (t *routingTable) all() []dhtPeer {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []dhtPeer
	for _, b := range t.buckets {
		out = append(out, b...)
	}
	return out
}

// learnedPeers - что в таблице сверх bootstrap, это и сохраняем
func learnedPeers(rt *routingTable, bootstrap []relayHop) []relayHop {
	skip := map[string]bool{}
	for _, h := range bootstrap {
		skip[h.addr] = true
	}
	var out []relayHop
	for _, p := range rt.all() {
		if !skip[p.addr] {
			out = append(out, relayHop{addr: p.addr, key: p.key})
		}
	}
	return out
}

// savePeersLoop сохраняет найденных раз в peersSaveEvery
func savePeersLoop(path string, rt *routingTable, bootstrap []relayHop) {
	for range time.Tick(peersSaveEvery) {
		if err := savePeers(path, learnedPeers(rt, bootstrap)); err != nil {
			fmt.Println("Пиры: не сохранились:", err)
		}
	}
}
