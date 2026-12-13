package main

import (
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"github.com/flynn/noise"
)

type node struct {
	cs		noise.CipherSuite
	kp		noise.DHKey
	cfg		*nodeConfig
	cc		circuitCfg
	rt		*routingTable
	self		nodeID
	bootstrap	[]relayHop
	misses		map[nodeID]int

	bmu	sync.Mutex
	tmu	sync.Mutex
	tunnels	[]*tunnelRun

	started	time.Time
	kick	chan struct{}
	reach	reachInfo

	svcDir	string
	hsMu	sync.Mutex
	hsvcs	map[string]*hsService

	proxy	*httpProxy
}

func runNode(confPath string) error {
	if _, err := startNode(confPath); err != nil {
		return err
	}
	select {}
}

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

	n.startTunnels()
	n.proxy = newHttpProxy(n)
	if err := n.proxy.apply(cfg.proxy); err != nil {
		fmt.Println("[ОШИБКА] HTTP-прокси не запущен:", err)
	}
	n.svcDir = filepath.Dir(confPath)
	n.setServices(cfg.services)
	return n, nil
}

func (n *node) findPeer(addr string) (relayHop, bool) {
	for _, p := range n.rt.all() {
		if p.addr == addr {
			return relayHop{addr: p.addr, key: p.key}, true
		}
	}
	return relayHop{}, false
}
