package main

import (
	"bytes"
	"crypto/sha256"
	"math/bits"
	"sort"
	"sync"
	"time"
)

const (
	idSize = 32 // sha256
	// сколько пиров держим в одном бакете (в Kademlia тоже 20)
	bucketK = 20
)

// nodeID - адрес ноды в DHT: хэш от её публичного ключа Noise
type nodeID [idSize]byte

// ID нельзя выбрать самому - он следует из ключа, а ключ мы проверяем в хендшейке
func idFromKey(pub []byte) nodeID {
	return sha256.Sum256(pub)
}

// расстояние - XOR двух ID
func (a nodeID) distance(b nodeID) nodeID {
	var d nodeID
	for i := range d {
		d[i] = a[i] ^ b[i]
	}
	return d
}

// номер бакета = позиция старшего единичного бита в расстоянии.
// Далёкие ноды (отличаются с нами уже в первом бите) уходят в 255, самые близкие в 0.
// Для своего же ID бакета нет, тогда ok=false
func (a nodeID) bucketIndex(b nodeID) (idx int, ok bool) {
	d := a.distance(b)
	for i, x := range d {
		if x != 0 {
			return idSize*8 - 1 - (i*8 + bits.LeadingZeros8(x)), true
		}
	}
	return 0, false
}

// dhtPeer - то, что известно о пире из таблицы
type dhtPeer struct {
	id   nodeID
	addr string // ip:порт
	key  []byte // публичный ключ Noise, по нему же потом закрепляется хоп
	seen time.Time
}

// routingTable - 256 бакетов. Внутри бакета старые в начале, свежие в конце
type routingTable struct {
	mu      sync.Mutex
	self    nodeID
	buckets [idSize * 8][]dhtPeer
}

func newRoutingTable(self nodeID) *routingTable {
	return &routingTable{self: self}
}

// update зовём, когда увидели пира живым (ответил, подключился)
// Знакомого двигаем в конец бакета, нового добавляем, если есть место
// Бакет полон и пир новый - возвращаем самого старого из бакета, сеть тут не трогаем:
// вызывающий пингует его. Ответил - новичка выбрасываем (старые живые лучше),
// молчит - remove(старый) и update(новичок) ещё раз
func (t *routingTable) update(p dhtPeer) (oldest *dhtPeer) {
	i, ok := t.self.bucketIndex(p.id)
	if !ok {
		return nil // это ты :D
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	p.seen = time.Now()
	b := t.buckets[i]
	for j := range b {
		if b[j].id == p.id {
			b = append(b[:j], b[j+1:]...)
			t.buckets[i] = append(b, p) // заодно обновился адрес, если сменился
			return nil
		}
	}
	if len(b) < bucketK {
		t.buckets[i] = append(b, p)
		return nil
	}
	o := b[0]
	return &o
}

func (t *routingTable) remove(id nodeID) {
	i, ok := t.self.bucketIndex(id)
	if !ok {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	b := t.buckets[i]
	for j := range b {
		if b[j].id == id {
			t.buckets[i] = append(b[:j], b[j+1:]...)
			return
		}
	}
}

// closest отдаёт до n пиров, ближайших к target. Это и есть ответ на FIND_NODE
// Тупо собираем всех и сортируем: таблица маленькая, хитрить с обходом бакетов незачем хз
func (t *routingTable) closest(target nodeID, n int) []dhtPeer {
	t.mu.Lock()
	defer t.mu.Unlock()

	var all []dhtPeer
	for _, b := range t.buckets {
		all = append(all, b...)
	}
	sort.Slice(all, func(i, j int) bool {
		di := all[i].id.distance(target)
		dj := all[j].id.distance(target)
		return bytes.Compare(di[:], dj[:]) < 0
	})
	if len(all) > n {
		all = all[:n]
	}
	return all
}
