package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

type hsTarget struct {
	n     *node
	pub   ed25519.PublicKey
	hopsN int
	port  uint16

	mu   sync.Mutex
	desc *hsDescriptor
	note string
}

func (t *hsTarget) setNote(s string) {
	t.mu.Lock()
	t.note = s
	t.mu.Unlock()
}

func (t *hsTarget) getNote() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.note
}

func (t *hsTarget) build() (*clientCircuit, error) {
	t.mu.Lock()
	d := t.desc
	t.mu.Unlock()
	if d == nil || !d.expires.After(time.Now().Add(time.Minute)) {
		t.setNote("ищу адрес")
		var err error
		d, err = t.n.hsGetPub(t.pub)
		if err != nil {
			return nil, fmt.Errorf("адрес не найден в сети: %v", err)
		}
		t.mu.Lock()
		t.desc = d
		t.mu.Unlock()
	}
	t.setNote("строю цепочки")
	var last error
	start := randN(len(d.points))
	for k := 0; k < len(d.points); k++ {
		pt := d.points[(start+k)%len(d.points)]
		c, err := t.n.hsJoin(d, pt, t.hopsN)
		if err == nil {
			c.beginData = []byte{byte(t.port >> 8), byte(t.port)}
			return c, nil
		}
		last = err
	}

	t.mu.Lock()
	t.desc = nil
	t.mu.Unlock()
	return nil, fmt.Errorf("сервис не отвечает (он выключен или недоступен): %v", last)
}

func (n *node) hsJoin(d *hsDescriptor, pt hsPoint, hopsN int) (*clientCircuit, error) {
	relay := relayHop{addr: pt.addr, key: pt.key}
	var hops []relayHop
	if hopsN > 1 {
		mids, err := pickHops(n.peerTable(), hopsN-1, relay.addr)
		if err != nil {
			return nil, errors.New("мало пиров для туннеля такой длины: добавь стартовых пиров во вкладке «NetDB» или подожди, пока узел найдёт других")
		}
		hops = mids
	}
	hops = append(hops, relay)
	c, _, err := buildPlain(n.cs, n.kp, hops)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*clientCircuit, error) {
		c.link.conn.Close()
		return nil, err
	}
	init, msg1, err := hopStart(n.cs, d.xkey)
	if err != nil {
		return fail(err)
	}
	joinID := make([]byte, joinIDSize)
	if _, err := rand.Read(joinID); err != nil {
		return fail(err)
	}
	req := append(append(append([]byte(nil), pt.token...), joinID...), msg1...)
	last := len(hops) - 1
	c.link.conn.SetDeadline(time.Now().Add(chainTimeout))
	if err := c.sendTo(last, rcRendJoin, 0, req); err != nil {
		return fail(err)
	}
	for {
		from, cmd, _, data, err := c.recv()
		if err != nil {
			return fail(err)
		}
		if from != last {
			continue
		}
		switch cmd {
		case rcRendJoined:
			h, err := init.finish(data)
			if err != nil {
				return fail(fmt.Errorf("сквозной хендшейк: %w", err))
			}
			c.hops = append(c.hops, h)
			c.link.conn.SetDeadline(time.Time{})
			return c, nil
		case rcError:
			return fail(fmt.Errorf("узел-посредник отказал: %s", data))
		}
	}
}

func (n *node) addTunnelHs(t tunnelCfg) (*tunnelRun, error) {
	pub, err := parseHsAddress(t.addr)
	if err != nil {
		return nil, fmt.Errorf("адрес не подошёл: %v", err)
	}
	port := t.port
	if port == 0 {
		port = 80
	}
	n.tmu.Lock()
	defer n.tmu.Unlock()
	for _, x := range n.tunnels {
		if x.cfg.local == t.local {
			return nil, fmt.Errorf("локальный адрес %s уже занят другим туннелем", t.local)
		}
	}
	p := newPool(n.cs, n.kp, nil, t.hops, "", nil, t.pool)
	p.hs = &hsTarget{n: n, pub: pub, hopsN: t.hops, port: uint16(port), note: "ищу адрес"}
	ln, err := net.Listen("tcp", t.local)
	if err != nil {
		return nil, fmt.Errorf("не открыть %s: %v", t.local, err)
	}
	tr := &tunnelRun{cfg: t, pool: p, started: time.Now()}
	n.tunnels = append(n.tunnels, tr)
	go p.maintain()
	go func() {
		err := p.serveOn(ln)
		if !errors.Is(err, errPoolStopped) {
			fmt.Println("Туннель", t.local, "остановился:", err)
		}
		p.shutdown()
		n.forgetTunnel(tr)
	}()
	fmt.Println("Туннель", t.local, "->", t.addr, "порт", port, "запущен")
	return tr, nil
}
