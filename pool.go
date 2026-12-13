package main

import (
	"errors"
	"fmt"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/flynn/noise"
)

const (
	dirtyMin	= 10 * time.Minute
	dirtyMax	= 15 * time.Minute
	hardMin		= 30 * time.Minute
	hardMax		= 60 * time.Minute

	getWait		= 15 * time.Second
	sweepEvery	= 5 * time.Second
	backoffMax	= 30 * time.Second
)

type pooled struct {
	id	int
	c	*clientCircuit
	last	int
	hardAt	time.Time
	dirtyAt	time.Time
	users	int
	retired	bool
	dead	chan struct{}
	once	sync.Once
}

type circuitPool struct {
	cs		noise.CipherSuite
	kp		noise.DHKey
	table		[]relayHop
	hopsN		int
	target		string
	targetKey	[]byte
	size		int
	hs		*hsTarget

	mu	sync.Mutex
	list	[]*pooled
	avail	chan struct{}
	nextN	int
	wake	chan struct{}

	done		chan struct{}
	stopOnce	sync.Once
	ln		net.Listener

	connsTotal	atomic.Int64
	connsActive	atomic.Int64
	bytesUp		atomic.Int64
	bytesDown	atomic.Int64
	built		atomic.Int64
	buildFails	atomic.Int64
	lastErr		string
}

func newPool(cs noise.CipherSuite, kp noise.DHKey, table []relayHop, hopsN int, target string, targetKey []byte, size int) *circuitPool {
	return &circuitPool{
		cs:	cs, kp: kp, table: table, hopsN: hopsN,
		target:	target, targetKey: targetKey, size: size,
		avail:	make(chan struct{}),
		wake:	make(chan struct{}, 1),
		done:	make(chan struct{}),
	}
}

func between(lo, hi time.Duration) time.Duration {
	return lo + time.Duration(rand.Int63n(int64(hi-lo)))
}

func (p *circuitPool) poke() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (p *circuitPool) add(c *clientCircuit) {
	last := len(c.hops) - 1
	p.mu.Lock()
	p.nextN++
	pc := &pooled{
		id:	p.nextN,
		c:	c,
		last:	last,
		hardAt:	time.Now().Add(between(hardMin, hardMax)),
		dead:	make(chan struct{}),
	}
	p.list = append(p.list, pc)
	p.lastErr = ""
	p.built.Add(1)
	close(p.avail)
	p.avail = make(chan struct{})
	p.mu.Unlock()

	go func() {
		err := c.streamLoop(last)
		p.kill(pc, fmt.Sprint(err))
	}()
	go p.keepalive(pc)
	fmt.Println("Цепочка", pc.id, "в пуле")
}

func (p *circuitPool) keepalive(pc *pooled) {
	t := time.NewTimer(keepGap())
	defer t.Stop()
	for {
		select {
		case <-t.C:
			if err := pc.c.sendTo(pc.last, rcDrop, 0, nil); err != nil {
				p.kill(pc, "keepalive: "+err.Error())
				return
			}
			t.Reset(keepGap())
		case <-pc.dead:
			return
		}
	}
}

func (p *circuitPool) kill(pc *pooled, why string) {
	pc.once.Do(func() {
		close(pc.dead)
		p.mu.Lock()
		for i, x := range p.list {
			if x == pc {
				p.list = append(p.list[:i], p.list[i+1:]...)
				break
			}
		}
		p.mu.Unlock()
		pc.c.closeStreams()
		pc.c.link.conn.Close()
		fmt.Println("Цепочка", pc.id, "закрыта:", why)
		p.poke()
	})
}

func (c *clientCircuit) closeStreams() {
	c.smu.Lock()
	ids := make([]uint16, 0, len(c.streams))
	for id := range c.streams {
		ids = append(ids, id)
	}
	c.smu.Unlock()
	for _, id := range ids {
		c.dropStream(id)
	}
}

func (p *circuitPool) get() *pooled {
	deadline := time.Now().Add(getWait)
	for {
		p.mu.Lock()
		var ok []*pooled
		for _, pc := range p.list {
			if !pc.retired {
				ok = append(ok, pc)
			}
		}
		if len(ok) > 0 {
			pc := ok[rand.Intn(len(ok))]
			if pc.dirtyAt.IsZero() {
				pc.dirtyAt = time.Now().Add(between(dirtyMin, dirtyMax))
			}
			pc.users++
			p.mu.Unlock()
			return pc
		}
		ch := p.avail
		p.mu.Unlock()
		p.poke()
		select {
		case <-ch:
		case <-time.After(time.Until(deadline)):
			return nil
		}
	}
}

func (p *circuitPool) release(pc *pooled) {
	p.mu.Lock()
	pc.users--
	p.mu.Unlock()
	p.poke()
}

func (p *circuitPool) need() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, pc := range p.list {
		if !pc.retired {
			n++
		}
	}
	return p.size - n
}

func (p *circuitPool) sweep() {
	type doomed struct {
		pc	*pooled
		why	string
	}
	var dead []doomed
	now := time.Now()

	p.mu.Lock()
	for _, pc := range p.list {
		if !pc.retired && !pc.dirtyAt.IsZero() && now.After(pc.dirtyAt) {
			pc.retired = true
			fmt.Println("Цепочка", pc.id, "больше не берёт новые потоки")
		}
		switch {
		case now.After(pc.hardAt):
			dead = append(dead, doomed{pc, "потолок жизни"})
		case pc.retired && pc.users == 0:
			dead = append(dead, doomed{pc, "отработала"})
		}
	}
	p.mu.Unlock()

	for _, d := range dead {
		p.kill(d.pc, d.why)
	}
}

func (p *circuitPool) buildOne() error {
	if p.hs != nil {
		c, err := p.hs.build()
		if err != nil {
			return err
		}
		p.add(c)
		return nil
	}
	hops, err := pickHops(p.getTable(), p.hopsN, p.target)
	if err != nil {
		return err
	}
	c, err := buildCircuit(p.cs, p.kp, hops, p.target, p.targetKey)
	if err != nil {
		return err
	}
	p.add(c)
	return nil
}

func (p *circuitPool) maintain() {
	tick := time.NewTicker(sweepEvery)
	defer tick.Stop()
	fails := 0
	defer p.killAll("туннель остановлен")
	for {
		if p.stopped() {
			return
		}
		p.sweep()
		for p.need() > 0 && !p.stopped() {
			if err := p.buildOne(); err != nil {
				fails++
				p.buildFails.Add(1)
				p.mu.Lock()
				p.lastErr = err.Error()
				p.mu.Unlock()
				wait := time.Duration(fails) * 2 * time.Second
				if wait > backoffMax {
					wait = backoffMax
				}
				fmt.Println("Цепочку построить не вышло:", err, "- повтор через", wait)
				select {
				case <-time.After(wait):
				case <-p.done:
					return
				}
				break
			}
			fails = 0
		}
		select {
		case <-tick.C:
		case <-p.wake:
		case <-p.done:
			return
		}
	}
}

func (p *circuitPool) serve(local string) error {
	ln, err := net.Listen("tcp", local)
	if err != nil {
		return err
	}
	fmt.Println("Слушаем локально на", local)
	return p.serveOn(ln)
}

func (p *circuitPool) serveOn(ln net.Listener) error {
	defer ln.Close()
	p.mu.Lock()
	p.ln = ln
	p.mu.Unlock()
	if p.stopped() {
		return errPoolStopped
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				if p.stopped() {
					return errPoolStopped
				}
				return err
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go p.handle(conn)
	}
}

func (p *circuitPool) handle(conn net.Conn) {
	pc := p.get()
	if pc == nil {
		fmt.Println("Нет готовой цепочки, соединение отброшено")
		conn.Close()
		return
	}
	p.connsTotal.Add(1)
	p.connsActive.Add(1)
	defer p.connsActive.Add(-1)

	pc.c.openStream(pc.last, &countConn{Conn: conn, up: &p.bytesUp, down: &p.bytesDown})
	p.release(pc)
}

type countConn struct {
	net.Conn
	up, down	*atomic.Int64
}

func (c *countConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.up.Add(int64(n))
	}
	return n, err
}

func (c *countConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.down.Add(int64(n))
	}
	return n, err
}
