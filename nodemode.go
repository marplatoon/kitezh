package main

import (
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"github.com/flynn/noise"
)

// node - единый режим: один процесс и слушает (релей), и ищет пиров, и держит исходящие
// туннели, и публикует скрытые сервисы. Что из этого включено, решает конфиг

type node struct {
	cs        noise.CipherSuite
	kp        noise.DHKey
	cfg       *nodeConfig // с чем узел запущен; после старта не меняется
	cc        circuitCfg  // как узел ведёт себя хопом: и для входящих, и для обратных соединений
	rt        *routingTable
	self      nodeID
	bootstrap []relayHop     // трогать только через bootstrapList/addBootstrap/removeBootstrap
	misses    map[nodeID]int // пир -> сколько раз подряд не ответил (трогает только discover)

	bmu     sync.Mutex // замок для bootstrap
	tmu     sync.Mutex // замок для tunnels
	tunnels []*tunnelRun

	started time.Time // когда узел запущен
	kick    chan struct{} // будит discover: пора искать пиров прямо сейчас
	reach   reachInfo     // видно ли узел из интернета (заполняет reachLoop)

	svcDir string                // каталог с файлами ключей адресов (рядом с node.conf)
	hsMu   sync.Mutex            // замок для hsvcs
	hsvcs  map[string]*hsService // движки адресов: имя файла ключа -> движок
}

// runNode - запуск из командной строки (-mode node): стартуем и живём, пока не остановят
func runNode(confPath string) error {
	if _, err := startNode(confPath); err != nil {
		return err
	}
	select {}
}

// startNode поднимает узел и сразу возвращает его: дальше им можно управлять на лету (панель)
func startNode(confPath string) (*node, error) {
	cfg, err := loadConfig(confPath)
	if err != nil {
		return nil, err
	}
	prof, err := loadShape(cfg.shape)
	if err != nil {
		return nil, fmt.Errorf("shape: %w", err)
	}
	shapeProf = prof

	cs := newCipherSuite()
	kp, err := loadOrCreateKeypair(cs, cfg.key)
	if err != nil {
		return nil, err
	}
	fmt.Println("Kitezh узел запущен, режим: node")
	fmt.Printf("Публичный ключ: %x\n", kp.Public)

	n := &node{cs: cs, kp: kp, cfg: cfg, self: idFromKey(kp.Public), misses: map[nodeID]int{}, started: time.Now(), kick: make(chan struct{}, 1)}
	n.rt = newRoutingTable(n.self)
	n.cc = circuitCfg{cs: cs, kp: kp, allow: cfg.allow, dht: n.rt, hs: newHsStore(), rend: newRendRegistry()}

	if cfg.peers != "" {
		boot, learned, err := loadPeers(cfg.peers)
		if err != nil {
			return nil, fmt.Errorf("peers: %w", err)
		}
		n.bootstrap = boot
		for _, h := range append(append([]relayHop{}, boot...), learned...) {
			n.rt.update(dhtPeer{id: idFromKey(h.key), addr: h.addr, key: h.key})
		}
		fmt.Printf("Пиры: bootstrap %d, найденных %d\n", len(boot), len(learned))
		go n.persistLoop()
	} else {
		fmt.Println("Внимание: peers не задан, искать пиров не от чего")
	}

	if cfg.noTransit {
		if cfg.listen != "" {
			fmt.Println("transit off: порт для приёма", cfg.listen, "игнорируется, узел не принимает чужой трафик")
		} else {
			fmt.Println("transit off: узел не принимает чужой трафик (свои туннели работают)")
		}
	}
	if addr := cfg.listenAddr(); addr != "" {
		ln, err := listenUTLS(addr)
		if err != nil {
			return nil, err
		}
		fmt.Println("Узел слушает на", addr)
		if cfg.announce == "" {
			fmt.Println("announce не задан: узел принимает подключения, но себя не публикует")
		}
		cc := n.cc
		go acceptLoop(ln, cs, kp, func(p peer) { handleCircuit(p, cc) })
	}

	done := make(chan struct{})
	go n.discover(done)
	go n.reachLoop(done)

	// туннели не ждут первого обхода DHT: пул сам повторяет попытки, а таблицу ему обновляет refreshTable
	n.startTunnels()
	n.svcDir = filepath.Dir(confPath)
	n.setServices(cfg.services)
	return n, nil
}

// findPeer ищет пира в таблице по адресу: ключ релея берём оттуда
func (n *node) findPeer(addr string) (relayHop, bool) {
	for _, p := range n.rt.all() {
		if p.addr == addr {
			return relayHop{addr: p.addr, key: p.key}, true
		}
	}
	return relayHop{}, false
}
