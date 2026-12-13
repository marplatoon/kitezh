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
	idSize	= 32

	bucketK	= 20
)

type nodeID [idSize]byte

func idFromKey(pub []byte) nodeID {
	return sha256.Sum256(pub)
}

func (a nodeID) distance(b nodeID) nodeID {
	var d nodeID
	for i := range d {
		d[i] = a[i] ^ b[i]
	}
	return d
}

func (a nodeID) bucketIndex(b nodeID) (idx int, ok bool) {
	d := a.distance(b)
	for i, x := range d {
		if x != 0 {
			return idSize*8 - 1 - (i*8 + bits.LeadingZeros8(x)), true
		}
	}
	return 0, false
}

type dhtPeer struct {
	id	nodeID
	addr	string
	key	[]byte
	seen	time.Time
}

type routingTable struct {
	mu	sync.Mutex
	self	nodeID
	buckets	[idSize * 8][]dhtPeer
}

func newRoutingTable(self nodeID) *routingTable {
	return &routingTable{self: self}
}

func (t *routingTable) update(p dhtPeer) (oldest *dhtPeer) {
	i, ok := t.self.bucketIndex(p.id)
	if !ok {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	p.seen = time.Now()
	b := t.buckets[i]
	for j := range b {
		if b[j].id == p.id {
			b = append(b[:j], b[j+1:]...)
			t.buckets[i] = append(b, p)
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
