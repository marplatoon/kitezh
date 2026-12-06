package main

import (
	"crypto/rand"
	"fmt"
	"time"

	"github.com/flynn/noise"
)

const (
	lookupWidth   = 3 // сколько пиров спрашиваем за один круг, они же хопы одной цепочки
	lookupRounds  = 4 // сколько кругов максимум за один поиск
	missesToDrop  = 3 // столько неудач подряд, и пира выкидываем из таблицы
	discoverEvery = 10 * time.Minute
	discoverQuick = time.Minute // период поиска, пока в таблице меньше discoverFew пиров
	discoverFew   = 8
)

// есть ли пир в таблице. Свой ID считаем "уже есть", себя в таблицу не кладём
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

// buildPlain строит цепочку только из релеев, без цели на конце: нам нужно
// спрашивать самих хопов. При ошибке второе значение - номер хопа, на котором
// сломалось (чтобы записать промах именно ему). Закрыть c.link.conn должен вызывающий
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

// lookup - итеративный поиск ближайших к target. Каждый круг берём до lookupWidth
// ещё не спрошенных пиров, ближайших к цели, строим через них цепочку и у каждого
// хопа просим FIND_NODE. Всё найденное падает в таблицу. Заканчиваем, когда спрашивать некого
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
			// после таймаута цепочка, скорее всего, уже мертва, дальше не лезем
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

// learn кладёт в таблицу пира, о котором нам рассказали. Лично мы с ним не общались,
// поэтому знакомых второй раз не трогаем. Враньё хопа тут пока не ловим (сибилы отложены)
func (n *node) learn(p dhtPeer) bool {
	if n.rt.has(p.id) {
		return false
	}
	return n.rt.update(p) == nil
}

// пир ответил нам лично: сбрасываем промахи и освежаем запись
func (n *node) noteOK(p dhtPeer) {
	delete(n.misses, p.id)
	n.rt.update(p)
}

// один промах - не приговор: таймаут бывает от перегрузки или мигающей блокировки
func (n *node) noteMiss(p dhtPeer) {
	n.misses[p.id]++
	if n.misses[p.id] >= missesToDrop {
		n.rt.remove(p.id)
		delete(n.misses, p.id)
		fmt.Println("DHT: пир", p.addr, "не отвечает, выкинут из таблицы")
	}
}

// persist сохраняет найденных пиров в файл (раздел после # peers)
func (n *node) persist() {
	if n.cfg.peers == "" {
		return
	}
	if err := savePeers(n.cfg.peers, learnedPeers(n.rt, n.bootstrapList())); err != nil {
		fmt.Println("Пиры: не сохранились:", err)
	}
}

// discover - вся жизнь DHT-части узла в одной горутине (поэтому n.misses без замка).
// Сначала ищем себя и пару случайных ID (так заполняются бакеты), анонсируемся и
// закрываем done: после этого можно запускать туннели. Дальше раз в discoverEvery
// обновляем таблицу, а анонс повторяем реже
func (n *node) discover(done chan<- struct{}) {
	n.lookup(n.self)
	for i := 0; i < 2; i++ {
		n.lookup(randomID())
	}
	n.announceAll()
	last := time.Now()
	n.persist() // не ждём таймера: убили процесс - найденное уже в файле
	fmt.Println("DHT: первый обход закончен, в таблице", len(n.rt.all()), "пиров")
	close(done)

	for {
		// пока пиров мало, ищем чаще; новый стартовый пир будит поиск сразу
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
