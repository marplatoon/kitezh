package main

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"
)

const (
	hsKeepers  = 3
	hsReqTime  = 20 * time.Second
	hsFindRnds = 3
)

func (n *node) hsFindKeepers(key nodeID) []dhtPeer {
	asked := map[nodeID]bool{}
	for round := 0; round < hsFindRnds; round++ {
		var batch []dhtPeer
		for _, p := range n.rt.closest(key, bucketK) {
			if !asked[p.id] {
				batch = append(batch, p)
				if len(batch) == lookupWidth {
					break
				}
			}
		}
		if len(batch) == 0 {
			break
		}
		hops := make([]relayHop, len(batch))
		for i, p := range batch {
			asked[p.id] = true
			hops[i] = relayHop{addr: p.addr, key: p.key}
		}
		c, _, err := buildPlain(n.cs, n.kp, hops)
		if err != nil {
			continue
		}
		for k := range batch {
			peers, err := c.findNode(k, key)
			if err != nil {
				break
			}
			for _, q := range peers {
				n.learn(q)
			}
		}
		c.link.conn.Close()
	}
	return n.rt.closest(key, hsKeepers)
}

func (n *node) hsAsk(keeper dhtPeer, cmd, okCmd byte, data []byte) ([]byte, error) {
	mid, err := pickHops(n.peerTable(), 1, keeper.addr)
	if err != nil {
		return nil, errors.New("мало пиров для безопасного туннеля: добавь стартовых пиров во вкладке «NetDB» или подожди, пока узел найдёт других")
	}
	hops := []relayHop{mid[0], {addr: keeper.addr, key: keeper.key}}
	c, _, err := buildPlain(n.cs, n.kp, hops)
	if err != nil {
		return nil, err
	}
	defer c.link.conn.Close()

	c.link.conn.SetDeadline(time.Now().Add(hsReqTime))
	if err := c.sendTo(1, cmd, 0, data); err != nil {
		return nil, err
	}
	for {
		from, got, _, body, err := c.recv()
		if err != nil {
			return nil, err
		}
		if from != 1 {
			continue
		}
		switch got {
		case okCmd:
			return body, nil
		case rcError:
			return nil, fmt.Errorf("узел с адресами ответил отказом: %s", body)
		}
	}
}

func (n *node) hsPut(sk *serviceKeys, d *hsDescriptor) error {
	raw, err := d.encode(sk)
	if err != nil {
		return err
	}
	keepers := n.hsFindKeepers(hsStoreKey(sk.edPub))
	if len(keepers) == 0 {
		return errors.New("нет пиров, на которых можно опубликовать адрес: добавь стартовых пиров во вкладке «NetDB»")
	}
	ok := 0
	var last error
	for _, k := range keepers {
		if _, err := n.hsAsk(k, rcHsPut, rcHsPutOk, raw); err != nil {
			last = err
			fmt.Println("Сервис: хранитель", k.addr, "не принял запись:", err)
			continue
		}
		ok++
	}
	need := 2
	if len(keepers) < need {
		need = len(keepers)
	}
	if ok < need {
		return fmt.Errorf("запись приняли %d из %d, последняя ошибка: %v", ok, len(keepers), last)
	}
	return nil
}

func (n *node) hsGet(addr string) (*hsDescriptor, error) {
	pub, err := parseHsAddress(addr)
	if err != nil {
		return nil, err
	}
	return n.hsGetPub(pub)
}

func (n *node) hsGetPub(pub ed25519.PublicKey) (*hsDescriptor, error) {
	key := hsStoreKey(pub)
	addr := hsAddress(pub)
	keepers := n.hsFindKeepers(key)
	if len(keepers) == 0 {
		return nil, errors.New("нет пиров, у которых можно спросить адрес: добавь стартовых пиров во вкладке «NetDB»")
	}
	var best *hsDescriptor
	var last error = errors.New("адрес не найден в сети: проверь, что он написан без ошибок и что сервис включён")
	for _, k := range keepers {
		raw, err := n.hsAsk(k, rcHsGet, rcHsData, key[:])
		if err != nil {
			last = err
			continue
		}
		d, err := parseHsDescriptor(raw)
		if err == nil {
			err = d.checkTime(time.Now())
		}
		if err == nil {
			err = d.forAddress(addr)
		}
		if err != nil {
			last = err
			continue
		}
		if best == nil || d.expires.After(best.expires) {
			best = d
		}
	}
	if best == nil {
		return nil, last
	}
	return best, nil
}
