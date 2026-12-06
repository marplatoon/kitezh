package main

import (
	"errors"
	"net/netip"
	"sync"
	"time"
)

const (
	rcHsPut   byte = 15
	rcHsPutOk byte = 16
	rcHsGet   byte = 17
	rcHsData  byte = 18

	hsMaxStored  = 1024
	hsPutPerMin  = 12
	hsGetPerMin  = 60
	hsPurgeEvery = 10 * time.Minute
)

type hsStored struct {
	raw     []byte
	expires time.Time
}

type hsStore struct {
	mu    sync.Mutex
	items map[nodeID]hsStored
	putL  hsLimiter
	getL  hsLimiter
}

func newHsStore() *hsStore {
	s := &hsStore{
		items: map[nodeID]hsStored{},
		putL:  hsLimiter{max: hsPutPerMin},
		getL:  hsLimiter{max: hsGetPerMin},
	}
	go func() {
		for {
			time.Sleep(hsPurgeEvery)
			s.mu.Lock()
			s.purgeLocked(time.Now())
			s.mu.Unlock()
		}
	}()
	return s
}

func (s *hsStore) purgeLocked(now time.Time) {
	for k, v := range s.items {
		if !v.expires.After(now) {
			delete(s.items, k)
		}
	}
}

func (s *hsStore) put(raw []byte, now time.Time) error {
	d, err := parseHsDescriptor(raw)
	if err != nil {
		return err
	}
	if err := d.checkTime(now); err != nil {
		return err
	}
	key := hsStoreKey(d.pub)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeLocked(now)
	if old, ok := s.items[key]; ok {
		if !d.expires.After(old.expires) {
			return nil
		}
	} else if len(s.items) >= hsMaxStored {
		return errors.New("хранилище переполнено")
	}
	s.items[key] = hsStored{raw: append([]byte(nil), raw...), expires: d.expires}
	return nil
}

func (s *hsStore) get(key nodeID, now time.Time) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeLocked(now)
	v, ok := s.items[key]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), v.raw...), true
}

type hsLimiter struct {
	mu   sync.Mutex
	max  int
	hits map[netip.Addr][]time.Time
}

func (l *hsLimiter) allow(ip netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.hits == nil {
		l.hits = map[netip.Addr][]time.Time{}
	}
	if len(l.hits) > 4096 {
		for k, v := range l.hits {
			if len(v) == 0 || now.Sub(v[len(v)-1]) > time.Minute {
				delete(l.hits, k)
			}
		}
	}
	recent := l.hits[ip][:0]
	for _, t := range l.hits[ip] {
		if now.Sub(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	if len(recent) >= l.max {
		l.hits[ip] = recent
		return false
	}
	l.hits[ip] = append(recent, now)
	return true
}

func (c *circuit) prevIP() netip.Addr {
	ap, err := netip.ParseAddrPort(c.in.conn.RemoteAddr().String())
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

func (c *circuit) hsPut(d []byte) error {
	s := c.cfg.hs
	if s == nil {
		return c.reply(rcError, 0, []byte("хранилище выключено"))
	}
	if !s.putL.allow(c.prevIP()) {
		return c.reply(rcError, 0, []byte("слишком часто"))
	}
	if err := s.put(d, time.Now()); err != nil {
		return c.reply(rcError, 0, []byte(err.Error()))
	}
	return c.reply(rcHsPutOk, 0, nil)
}

func (c *circuit) hsGet(d []byte) error {
	s := c.cfg.hs
	if s == nil {
		return c.reply(rcError, 0, []byte("хранилище выключено"))
	}
	if len(d) != idSize {
		return errors.New("битый запрос дескриптора")
	}
	if !s.getL.allow(c.prevIP()) {
		return c.reply(rcError, 0, []byte("слишком часто"))
	}
	var key nodeID
	copy(key[:], d)
	raw, ok := s.get(key, time.Now())
	if !ok {
		return c.reply(rcError, 0, []byte("нет такого адреса"))
	}
	return c.reply(rcHsData, 0, raw)
}
