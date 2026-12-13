package main

import (
	"crypto/rand"
	"fmt"
	"time"

	"github.com/flynn/noise"
)

const (
	lookupWidth	= 3
	lookupRounds	= 4
	missesToDrop	= 3
	discoverEvery	= 10 * time.Minute
	discoverQuick	= time.Minute
	discoverFew	= 8
)

func (t *routingTable) has(id nodeID) bool {
	i, ok := t.self.bucketIndex(id)
	if !ok {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, p := range t.buckets[i] {
		if p.id == id {
			return true
		}
	}
	return false
}

func randomID() nodeID {
	var id nodeID
	rand.Read(id[:])
	return id
}

func buildPlain(cs noise.CipherSuite, kp noise.DHKey, hops []relayHop) (*clientCircuit, int, error) {
	conn, err := dialUTLS(hops[0].addr)
	if err != nil {
		return nil, 0, err
	}
	conn.SetDeadline(time.Now().Add(chainTimeout))

	recv, send, secret, err := handshakeClient(conn, cs, kp, hops[0].key)
	if err != nil {
		conn.Close()
		return nil, 0, fmt.Errorf("хендшейк с хопом 1: %w", err)
	}
	c := &clientCircuit{link: peer{conn: conn, send: send, recv: recv, secret: secret}}

	if err := sendCmd(c.link, cmdCreateFast, nil); err != nil {
		conn.Close()
		return nil, 0, err
	}
	typ, _, err := recvCmd(c.link)
	if err != nil || typ != cmdCreated {
		conn.Close()
		return nil, 0, fmt.Errorf("хоп 1 не создал цепочку: typ=%d err=%v", typ, err)
	}
	h1, err := newHop(secret)
	if err != nil {
		conn.Close()
		return nil, 0, err
	}
	c.hops = []*hop{h1}

	for i := 1; i < len(hops); i++ {
		if err := c.extend(cs, hops[i].addr, hops[i].key); err != nil {
			conn.Close()
			return nil, i, fmt.Errorf("продление до хопа %d: %w", i+1, err)
		}
	}
	conn.SetDeadline(time.Time{})
	return c, -1, nil
}

func (n *node) lookup(target nodeID) {
	asked := map[nodeID]bool{}
	for round := 0; round < lookupRounds; round++ {
		var batch []dhtPeer
		for _, p := range n.rt.closest(target, bucketK) {
			if !asked[p.id] {
				batch = append(batch, p)
				if len(batch) == lookupWidth {
					break
				}
			}
		}
		if len(batch) == 0 {
			if round == 0 {
				fmt.Println("DHT: таблица пуста или все уже спрошены, искать некого")
			}
			return
		}
		for _, p := range batch {
			asked[p.id] = true
		}
		n.queryBatch(batch, target)
	}
}

func (n *node) queryBatch(batch []dhtPeer, target nodeID) {
	hops := make([]relayHop, len(batch))
	for i, p := range batch {
		hops[i] = relayHop{addr: p.addr, key: p.key}
	}
	c, bad, err := buildPlain(n.cs, n.kp, hops)
	if err != nil {
		fmt.Println("DHT: цепочка не построилась:", err)
		if bad >= 0 && bad < len(batch) {
			n.noteMiss(batch[bad])
		}
		return
	}
	defer c.link.conn.Close()

	for k, p := range batch {
		peers, err := c.findNode(k, target)
		if err != nil {

			fmt.Println("DHT: FIND_NODE у", p.addr, "не вышел:", err)
			n.noteMiss(p)
			return
		}
		n.noteOK(p)
		added := 0
		for _, q := range peers {
			if n.learn(q) {
				added++
			}
		}
		fmt.Printf("DHT: %s вернул %d пиров, новых %d\n", p.addr, len(peers), added)
	}
}

func (n *node) learn(p dhtPeer) bool {
	if n.rt.has(p.id) {
		return false
	}
	return n.rt.update(p) == nil
}

func (n *node) noteOK(p dhtPeer) {
	delete(n.misses, p.id)
	n.rt.update(p)
}

func (n *node) noteMiss(p dhtPeer) {
	n.misses[p.id]++
	if n.misses[p.id] >= missesToDrop {
		n.rt.remove(p.id)
		delete(n.misses, p.id)
		fmt.Println("DHT: пир", p.addr, "не отвечает, выкинут из таблицы")
	}
}

func (n *node) persist() {
	if n.cfg.peers == "" {
		return
	}
	if err := savePeers(n.cfg.peers, learnedPeers(n.rt, n.bootstrapList())); err != nil {
		fmt.Println("Пиры: не сохранились:", err)
	}
}

func (n *node) discover(done chan<- struct{}) {
	n.lookup(n.self)
	for i := 0; i < 2; i++ {
		n.lookup(randomID())
	}
	n.announceAll()
	last := time.Now()
	n.persist()
	fmt.Println("DHT: первый обход закончен, в таблице", len(n.rt.all()), "пиров")
	close(done)

	for {

		wait := discoverEvery
		if len(n.rt.all()) < discoverFew {
			wait = discoverQuick
		}
		select {
		case <-time.After(wait):
		case <-n.kick:
		}
		n.lookup(n.self)
		n.lookup(randomID())
		n.persist()
		if time.Since(last) >= announceEvery {
			n.announceAll()
			last = time.Now()
		}
	}
}
