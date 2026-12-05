package main

import (
	"fmt"
	"sync"

	"github.com/flynn/noise"
)

// node - единый режим: один процесс и слушает (релей/сервис за ним), и ищет пиров,
// и держит исходящие туннели, и, если за NAT, сидит слушателем на релее.
// Что из этого включено, решает конфиг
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

	n := &node{cs: cs, kp: kp, cfg: cfg, self: idFromKey(kp.Public), misses: map[nodeID]int{}}
	n.rt = newRoutingTable(n.self)
	n.cc = circuitCfg{cs: cs, kp: kp, allow: cfg.allow, forward: cfg.forward, dht: n.rt}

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

	if cfg.listen != "" {
		ln, err := listenUTLS(cfg.listen)
		if err != nil {
			return nil, err
		}
		fmt.Println("Узел слушает на", cfg.listen)
		if cfg.announce == "" {
			fmt.Println("announce не задан: узел принимает подключения, но себя не публикует")
		}
		// публичный узел умеет держать слушателей за NAT
		n.cc.listeners = newListenerRegistry()
		cc := n.cc
		go acceptLoop(ln, cs, kp, func(p peer) { handleCircuit(p, cc) })
	}

	if cfg.via != "" {
		r, ok := n.findPeer(cfg.via)
		if !ok {
			return nil, fmt.Errorf("via: релея %s нет в peers, нужны его адрес и ключ", cfg.via)
		}
		fmt.Println("Узел за NAT: сажусь слушателем на релей", r.addr)
		go n.holdListener(r)
	}

	done := make(chan struct{})
	go n.discover(done)

	// туннели не ждут первого обхода DHT: пул сам повторяет попытки, а таблицу ему обновляет refreshTable
	n.startTunnels()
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
