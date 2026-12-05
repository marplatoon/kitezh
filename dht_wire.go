package main

import (
	"errors"
	"fmt"
	"net/netip"
	"time"
)

const (
	// 16 влезает в одну ячейку / больше не влезет типо
	maxDhtReply = 16
	// таймаут на FIND_NODE
	dhtTimeout = 10 * time.Second
)

var errBadNodes = errors.New("битый ответ DHT")

// ответ: [сколько 1] и дальше на каждого пира [len addr 1][addr][ключ 32].
// ID не слать, он считается из ключа
func encodeNodes(peers []dhtPeer) []byte {
	out := []byte{0}
	for _, p := range peers {
		if len(p.addr) == 0 || len(p.addr) > 255 || len(p.key) != keySize {
			continue
		}
		// не влезло - отдаём сколько вошло, ipv6-адреса длиннее
		if len(out)+1+len(p.addr)+keySize > relCap {
			break
		}
		out = append(out, byte(len(p.addr)))
		out = append(out, p.addr...)
		out = append(out, p.key...)
		out[0]++
	}
	return out
}

func decodeNodes(d []byte) ([]dhtPeer, error) {
	if len(d) < 1 {
		return nil, errBadNodes
	}
	cnt := int(d[0])
	if cnt > maxDhtReply {
		return nil, errors.New("в ответе DHT слишком много пиров")
	}
	d = d[1:]
	peers := make([]dhtPeer, 0, cnt)
	for i := 0; i < cnt; i++ {
		if len(d) < 1 {
			return nil, errBadNodes
		}
		n := int(d[0])
		if n == 0 || len(d) < 1+n+keySize {
			return nil, errBadNodes
		}
		addr := string(d[1 : 1+n])
		// копия, чтобы не держать ссылку на буфер ячейки
		key := append([]byte(nil), d[1+n:1+n+keySize]...)
		d = d[1+n+keySize:]
		// домены нельзя, как и везде
		if _, err := netip.ParseAddrPort(addr); err != nil {
			return nil, fmt.Errorf("в ответе DHT плохой адрес %q: %v", addr, err)
		}
		peers = append(peers, dhtPeer{id: idFromKey(key), addr: addr, key: key})
	}
	return peers, nil
}

// dhtFind - хоп получил FIND_NODE: в данных target (32 байта),
// ответ идёт с ближайшими из нашей таблицы
func (c *circuit) dhtFind(d []byte) error {
	if c.cfg.dht == nil {
		return c.reply(rcError, 0, []byte("DHT выключен"))
	}
	if len(d) != idSize {
		return errors.New("битый FIND_NODE")
	}
	var target nodeID
	copy(target[:], d)
	return c.reply(rcDhtNodes, 0, encodeNodes(c.cfg.dht.closest(target, maxDhtReply)))
}

// findNode спрашивает хоп k этой цепочки, кого он знает ближе всего к target.
// Цепочка должна быть отдельной, не из пула: recv тут читаем сами
func (c *clientCircuit) findNode(k int, target nodeID) ([]dhtPeer, error) {
	if k < 0 || k >= len(c.hops) {
		return nil, errors.New("в цепочке нет такого хопа")
	}
	c.link.conn.SetDeadline(time.Now().Add(dhtTimeout))
	defer c.link.conn.SetDeadline(time.Time{})

	if err := c.sendTo(k, rcDhtFind, 0, target[:]); err != nil {
		return nil, err
	}
	for {
		from, cmd, _, data, err := c.recv()
		if err != nil {
			return nil, err
		}
		if from != k {
			continue
		}
		switch cmd {
		case rcDhtNodes:
			return decodeNodes(data)
		case rcError:
			return nil, fmt.Errorf("хоп %d: %s", k, data)
		}
	}
}
