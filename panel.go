package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	panelConfPath = "node.conf"
	logKeep       = 500
	peerShow      = 30
)

type logRing struct {
	mu    sync.Mutex
	lines []string
}

func (l *logRing) add(s string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, s)
	if len(l.lines) > logKeep {
		l.lines = l.lines[len(l.lines)-logKeep:]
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

func captureStdout(ring *logRing) (*os.File, error) {
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	os.Stdout = w
	term := make(chan string, 256)
	go func() {
		for s := range term {
			fmt.Fprintln(orig, s)
		}
	}()
	go func() {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			s := time.Now().Format("15:04:05") + "  " + strings.TrimRight(sc.Text(), "\r")
			ring.add(s)
			select {
			case term <- s:
			default:
			}
		}
		io.Copy(io.Discard, r)
	}()
	return orig, nil
}

var realStdout *os.File

func runPanel() {
	if restarted() {
		time.Sleep(restartWait)
	}
	ring := &logRing{}
	orig, err := captureStdout(ring)
	if err != nil {
		fmt.Println("Ошибка:", err)
		return
	}
	realStdout = orig
	say := func(format string, a ...any) {
		fmt.Fprintf(orig, format+"\n", a...)
	}

	n, abs, err := bootNode(panelConfPath)
	if err != nil {
		say("")
		say("Не удалось запустить узел: %v", err)
		for _, l := range ring.tail(15) {
			say("  %s", l)
		}
		say("Исправь %s вручную и запусти снова.", panelConfPath)
		fmt.Fprint(orig, "Нажми Enter, чтобы закрыть... ")
		bufio.NewReader(os.Stdin).ReadString('\n')
		os.Exit(1)
	}

	addr, err := startWeb(n, ring, abs)
	switch {
	case err != nil:
		say("Веб-панель не запущена: %v", err)
		say("Узел работает без неё. Адрес панели задаёт директива web в %s.", abs)
	case addr == "":
		say("Веб-панель выключена (web off в %s). Узел работает без управления.", abs)
	default:
		say("Веб-панель: http://%s/", addr)
		if !restarted() {
			if err := openBrowser("http://" + addr + "/"); err != nil {
				say("Браузер не открылся, зайди по адресу вручную: %v", err)
			}
		}
	}
	say("Остановить узел: Ctrl+C или кнопка \"Выключить узел\" в веб-панели.")
	select {}
}

func bootNode(conf string) (*node, string, error) {
	abs := conf
	if a, err := filepath.Abs(conf); err == nil {
		abs = a
	}
	first := false
	var class, local string
	cfg, err := loadConfig(conf)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, abs, err
		}
		first = true

		cfg = &nodeConfig{key: "node.key", peers: "peers.txt", announce: announceAuto, web: defaultWeb, proxy: defaultProxy()}

		class, local = classifyLocalAddrs()
		if class == netServer {
			cfg.listen = ":" + strconv.Itoa(freeListenPort(defaultListenPort))
		}
		if err := saveConfig(conf, cfg); err != nil {
			return nil, abs, err
		}
	}
	noPeers := cfg.peers == ""
	if noPeers {
		cfg.peers = "peers.txt"
	}

	if !first {
		changed, err := completeConfig(conf, cfg)
		switch {
		case err != nil && noPeers:
			return nil, abs, err
		case err != nil:
			fmt.Printf("Не удалось дополнить %s: %v\n", conf, err)
		case changed:
			fmt.Printf("%s дополнен недостающими настройками (копия: %s.bak)\n", conf, conf)
		}
	}
	if err := ensurePeersFile(cfg.peers); err != nil {
		return nil, abs, err
	}
	n, err := startNode(conf)
	if err != nil {
		return nil, abs, err
	}
	if first {
		fmt.Printf("Создан %s (ключ узла: %s)\n", conf, cfg.key)
		switch class {
		case netServer:
			fmt.Printf("Найден публичный адрес %s: узел принимает чужой трафик (transit) и публикуется, если порт открыт (порт для приёма %s)\n", local, cfg.listen)
		case netHome:
			fmt.Printf("Узел в домашней сети (адрес %s): публичным не станет; сервисы и туннели работают\n", local)
		}
	}
	if len(n.bootstrapList()) == 0 {
		fmt.Println("Список пиров пуст. Добавь хотя бы одного в веб-панели: раздел \"NetDB\".")
	}
	return n, abs, nil
}

func describeMode(c *nodeConfig) string {
	switch {
	case c.listen != "" && c.announce == announceAuto:
		return fmt.Sprintf("слушает %s, адрес публикуется, если порт открыт из интернета", c.listen)
	case c.listen != "" && c.announce != "":
		return fmt.Sprintf("публичный узел (слушает %s, анонс %s)", c.listen, c.announce)
	case c.listen != "":
		return fmt.Sprintf("слушает %s, себя не публикует", c.listen)
	default:
		return "только клиент"
	}
}

func tunnelTarget(t tunnelCfg) string {
	if t.addr != "" {
		return fmt.Sprintf("%s:%d", t.addr, t.port)
	}
	return t.target
}
