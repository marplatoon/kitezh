package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	reseedMaxAge   = 30 * 24 * time.Hour // старше - не берётся
	reseedMaxBytes = 64 << 10            // 64 KiB на весь файл
	reseedMaxPeers = 500                 // строк пиров не больше
	reseedTake     = 20                  // сколько случайных пиров берётся из списка
)

// loadReseedKeys разбирает встроенные ключи из reseed_keys.go.
// Нет ни одного ключа - ошибка: неподписанное не принимается никогда
func loadReseedKeys() ([][]byte, error) {
	var keys [][]byte
	for _, s := range reseedPubKeys {
		k, err := hex.DecodeString(strings.TrimSpace(s))
		if err != nil || len(k) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("кривой ключ в reseed_keys.go: %q (нужно 64 hex-символа)", s)
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil, errors.New("в reseed_keys.go нет ключей подписи, неподписанный список не принимаю")
	}
	return keys, nil
}

// verifyReseed проверяет подпись и формат, возвращает пиров
// Подписан весь текст до строки "# sig" включительно с \n перед ней
func verifyReseed(text string, keys [][]byte) ([]relayHop, error) {
	if len(keys) == 0 {
		return nil, errors.New("нет ключей подписи, неподписанный список не принимаю")
	}
	text = strings.TrimPrefix(text, "\xef\xbb\xbf")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	if len(text) > reseedMaxBytes {
		return nil, errors.New("список слишком большой")
	}

	const sigMark = "\n# sig "
	i := strings.LastIndex(text, sigMark)
	if i < 0 {
		return nil, errors.New("в списке нет подписи")
	}
	signed := text[:i+1]
	sigHex := strings.TrimSuffix(text[i+len(sigMark):], "\n")
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("подпись должна быть 128 hex-символов и последней в файле")
	}
	ok := false
	for _, k := range keys {
		if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, []byte(signed), sig) {
			ok = true
			break
		}
	}
	if !ok {
		return nil, errors.New("подпись не подошла ни к одному встроенному ключу")
	}

	// подпись верна, теперь заголовок и срок
	lines := strings.SplitN(signed, "\n", 3)
	if len(lines) < 3 || lines[0] != "# kitezh-reseed v1" {
		return nil, errors.New("первая строка должна быть '# kitezh-reseed v1'")
	}
	if !strings.HasPrefix(lines[1], "# time ") {
		return nil, errors.New("вторая строка должна быть '# time N'")
	}
	ts, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(lines[1], "# time ")), 10, 64)
	if err != nil {
		return nil, errors.New("в '# time' не число")
	}
	t := time.Unix(ts, 0)
	if time.Since(t) > reseedMaxAge {
		return nil, errors.New("список устарел (старше 30 дней)")
	}
	if t.After(time.Now().Add(time.Hour)) {
		return nil, errors.New("время списка из будущего")
	}

	hops, err := parsePeerLines(lines[2], "ресид")
	if err != nil {
		return nil, err
	}
	if len(hops) == 0 {
		return nil, errors.New("список пуст")
	}
	if len(hops) > reseedMaxPeers {
		return nil, fmt.Errorf("в списке больше %d пиров", reseedMaxPeers)
	}
	return hops, nil
}

// readReseedSource читает текст по URL (только https) или из файла
func readReseedSource(src string) (string, error) {
	if strings.HasPrefix(src, "http://") {
		return "", errors.New("http:// не поддерживается, нужен https://")
	}
	var r io.Reader
	if strings.HasPrefix(src, "https://") {
		client := &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if req.URL.Scheme != "https" {
					return errors.New("редирект на не-https запрещён")
				}
				if len(via) >= 5 {
					return errors.New("слишком много редиректов")
				}
				return nil
			},
		}
		resp, err := client.Get(src)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("HTTP статус %d", resp.StatusCode)
		}
		r = resp.Body
	} else {
		f, err := os.Open(src)
		if err != nil {
			return "", err
		}
		defer f.Close()
		r = f
	}
	data, err := io.ReadAll(io.LimitReader(r, reseedMaxBytes+1))
	if err != nil {
		return "", err
	}
	if len(data) > reseedMaxBytes {
		return "", errors.New("список слишком большой")
	}
	return string(data), nil
}

// fetchReseed: скачать (или прочитать) один список и проверить подпись
func fetchReseed(src string) ([]relayHop, error) {
	keys, err := loadReseedKeys()
	if err != nil {
		return nil, err
	}
	text, err := readReseedSource(src)
	if err != nil {
		return nil, err
	}
	return verifyReseed(text, keys)
}

// reseed качает списки со всех источников параллельно, мешает и кладёт
// reseedTake пиров в таблицу. Результат попадает в найденные, не в bootstrap
func (n *node) reseed(sources []string) (added int, err error) {
	if _, err := loadReseedKeys(); err != nil {
		return 0, err
	}
	if len(sources) == 0 {
		return 0, errors.New("нет источников")
	}

	hopsBySrc := make([][]relayHop, len(sources))
	errsBySrc := make([]error, len(sources))
	var wg sync.WaitGroup
	for i, src := range sources {
		wg.Add(1)
		go func(i int, src string) {
			defer wg.Done()
			hopsBySrc[i], errsBySrc[i] = fetchReseed(src)
		}(i, src)
	}
	wg.Wait()

	var all []relayHop
	seen := map[string]bool{}
	okCount := 0
	for i, src := range sources {
		if errsBySrc[i] != nil {
			fmt.Printf("Ресид: %s: %v\n", src, errsBySrc[i])
			continue
		}
		okCount++
		for _, h := range hopsBySrc[i] {
			if !seen[h.addr] {
				seen[h.addr] = true
				all = append(all, h)
			}
		}
	}
	if okCount == 0 {
		return 0, errors.New("ни один источник не сработал")
	}
	if okCount < len(sources) {
		fmt.Printf("Ресид: внимание, сработало источников: %d из %d\n", okCount, len(sources))
	}

	rand.Shuffle(len(all), func(a, b int) { all[a], all[b] = all[b], all[a] })
	got := len(all)
	if len(all) > reseedTake {
		all = all[:reseedTake]
	}
	for _, h := range all {
		if bytes.Equal(h.key, n.kp.Public) {
			continue
		}
		if n.learn(dhtPeer{id: idFromKey(h.key), addr: h.addr, key: h.key}) {
			added++
		}
	}
	n.persist()
	fmt.Printf("Ресид: получено пиров %d, добавлено %d\n", got, added)
	return added, nil
}

// autoReseed молча выходит, если ресид не нужен или не настроен
func (n *node) autoReseed() {
	if n.cfg.peers == "" || len(n.rt.all()) > 0 {
		return
	}
	if len(reseedPubKeys) == 0 || len(reseedSources) == 0 {
		return
	}
	fmt.Println("Пиров нет, пробую ресид...")
	if _, err := n.reseed(reseedSources); err != nil {
		fmt.Println("Ресид:", err)
	}
}
