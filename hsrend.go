package main

import (
	"errors"
	"sync"
	"time"
)

const (
	rcRendRegister   byte = 19
	rcRendRegistered byte = 20
	rcRendJoin       byte = 21
	rcRendIncoming   byte = 22
	rcRendAccept     byte = 23
	rcRendJoined     byte = 24

	maxRendPoints  = 256
	maxRendPending = 1024
	rendWait       = 30 * time.Second
	joinIDSize     = 16
)

type rendJoin struct {
	cc *circuit
	at time.Time
}

type rendRegistry struct {
	mu      sync.Mutex
	byToken map[string]*circuit
	pending map[string]rendJoin
}

func newRendRegistry() *rendRegistry {
	return &rendRegistry{byToken: map[string]*circuit{}, pending: map[string]rendJoin{}}
}

func (r *rendRegistry) add(token string, c *circuit) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.byToken[token]; !ok && len(r.byToken) >= maxRendPoints {
		return errors.New("слишком много меток")
	}
	r.byToken[token] = c
	return nil
}

func (r *rendRegistry) remove(token string, c *circuit) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byToken[token] == c {
		delete(r.byToken, token)
	}
}

func (r *rendRegistry) get(token string) *circuit {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.byToken[token]
}

func (r *rendRegistry) addPending(id string, cc *circuit) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	for k, v := range r.pending {
		if now.Sub(v.at) > rendWait {
			delete(r.pending, k)
		}
	}
	if _, dup := r.pending[id]; dup || len(r.pending) >= maxRendPending {
		return errors.New("встреча не принята")
	}
	r.pending[id] = rendJoin{cc: cc, at: now}
	return nil
}

func (r *rendRegistry) dropPending(id string) {
	r.mu.Lock()
	delete(r.pending, id)
	r.mu.Unlock()
}

func (r *rendRegistry) take(id string) *circuit {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.pending[id]
	if !ok || time.Since(v.at) > rendWait {
		delete(r.pending, id)
		return nil
	}
	delete(r.pending, id)
	return v.cc
}

func (c *circuit) rendRegister(d []byte) error {
	reg := c.cfg.rend
	if reg == nil {
		return c.reply(rcError, 0, []byte("точки входа выключены"))
	}
	if len(d) != tokenSize {
		return errors.New("битый REGISTER")
	}
	if err := reg.add(string(d), c); err != nil {
		return c.reply(rcError, 0, []byte(err.Error()))
	}
	c.rendToken = string(d)
	return c.reply(rcRendRegistered, 0, nil)
}

func (c *circuit) dropRend() {
	if c.rendToken != "" && c.cfg.rend != nil {
		c.cfg.rend.remove(c.rendToken, c)
	}
}

func (c *circuit) rendJoin(d []byte) error {
	reg := c.cfg.rend
	if reg == nil {
		return c.reply(rcError, 0, []byte("точки входа выключены"))
	}
	if len(d) <= tokenSize+joinIDSize {
		return errors.New("битый JOIN")
	}
	ctrl := reg.get(string(d[:tokenSize]))
	if ctrl == nil {
		return c.reply(rcError, 0, []byte("сервис здесь не зарегистрирован"))
	}
	id := string(d[tokenSize : tokenSize+joinIDSize])
	if err := reg.addPending(id, c); err != nil {
		return c.reply(rcError, 0, []byte(err.Error()))
	}
	if err := ctrl.reply(rcRendIncoming, 0, d[tokenSize:]); err != nil {
		reg.dropPending(id)
		return c.reply(rcError, 0, []byte("сервис не отвечает"))
	}
	return nil
}

func (c *circuit) rendAccept(d []byte) error {
	reg := c.cfg.rend
	if reg == nil || len(d) <= joinIDSize {
		return errors.New("битый ACCEPT")
	}
	cc := reg.take(string(d[:joinIDSize]))
	if cc == nil || cc == c {
		return c.reply(rcError, 0, []byte("встреча не найдена или просрочена"))
	}
	c.setSplice(cc)
	cc.setSplice(c)
	return cc.reply(rcRendJoined, 0, d[joinIDSize:])
}

func (c *circuit) setSplice(o *circuit) {
	c.spmu.Lock()
	c.splice = o
	c.spmu.Unlock()
}

func (c *circuit) getSplice() *circuit {
	c.spmu.Lock()
	defer c.spmu.Unlock()
	return c.splice
}

func (c *circuit) closeSplice() {
	if o := c.getSplice(); o != nil {
		o.in.conn.Close()
	}
}
