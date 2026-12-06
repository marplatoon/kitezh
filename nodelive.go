package main

import (
	"errors"
	"fmt"
	"net"
	"time"
)

var errPoolStopped = errors.New("туннель остановлен")

// --- пул: остановка и обновление таблицы на лету ---

func (p *circuitPool) stopped() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// shutdown глушит пул: закрывает локальный порт, maintain выходит и рубит цепочки
func (p *circuitPool) shutdown() {
	p.stopOnce.Do(func() {
		close(p.done)
		p.mu.Lock()
		ln := p.ln
		p.mu.Unlock()
		if ln != nil {
			ln.Close()
		}
		p.poke()
	})
}

func (p *circuitPool) killAll(why string) {
	p.mu.Lock()
	all := append([]*pooled(nil), p.list...)
	p.mu.Unlock()
	for _, pc := range all {
		p.kill(pc, why)
	}
}

func (p *circuitPool) getTable() []relayHop {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.table
}

func (p *circuitPool) setTable(t []relayHop) {
	p.mu.Lock()
	p.table = t
	p.mu.Unlock()
}

func (p *circuitPool) liveCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.list)
}

// --- узел: туннели и bootstrap, которые меняются, пока он работает ---

// tunnelRun - запущенный туннель
type tunnelRun struct {
	cfg     tunnelCfg
	pool    *circuitPool
	started time.Time
}

// poolStats - снимок статистики пула для панели
type poolStats struct {
	chains, size                          int
	conns, active, up, down, built, fails int64
	lastErr                               string
}

func (p *circuitPool) stats() poolStats {
	p.mu.Lock()
	chains := len(p.list)
	last := p.lastErr
	p.mu.Unlock()
	return poolStats{
		chains: chains, size: p.size,
		conns: p.connsTotal.Load(), active: p.connsActive.Load(),
		up: p.bytesUp.Load(), down: p.bytesDown.Load(),
		built: p.built.Load(), fails: p.buildFails.Load(),
		lastErr: last,
	}
}

// trafficTotals - сколько байт прошло через все запущенные туннели
func (n *node) trafficTotals() (up, down int64) {
	n.tmu.Lock()
	defer n.tmu.Unlock()
	for _, x := range n.tunnels {
		up += x.pool.bytesUp.Load()
		down += x.pool.bytesDown.Load()
	}
	return up, down
}

func (n *node) peerTable() []relayHop {
	var table []relayHop
	for _, p := range n.rt.all() {
		table = append(table, relayHop{addr: p.addr, key: p.key})
	}
	return table
}

// refreshTable подкладывает пулу свежую таблицу: пиры, найденные позже старта, тоже пойдут в хопы
func (n *node) refreshTable(p *circuitPool) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			p.setTable(n.peerTable())
		case <-p.done:
			return
		}
	}
}

// addTunnel запускает туннель сразу. Цепочки строит maintain пула, пока хопов не хватает - повторяет
func (n *node) addTunnel(t tunnelCfg) (*tunnelRun, error) {
	if t.addr != "" {
		return n.addTunnelHs(t)
	}
	n.tmu.Lock()
	defer n.tmu.Unlock()
	for _, x := range n.tunnels {
		if x.cfg.local == t.local {
			return nil, fmt.Errorf("локальный адрес %s уже занят другим туннелем", t.local)
		}
	}
	p := newPool(n.cs, n.kp, n.peerTable(), t.hops, t.target, t.targetKey, t.pool)
	desc := t.target
	ln, err := net.Listen("tcp", t.local)
	if err != nil {
		return nil, fmt.Errorf("не открыть %s: %v", t.local, err)
	}
	tr := &tunnelRun{cfg: t, pool: p, started: time.Now()}
	n.tunnels = append(n.tunnels, tr)
	go p.maintain()
	go n.refreshTable(p)
	go func() {
		err := p.serveOn(ln)
		if !errors.Is(err, errPoolStopped) {
			fmt.Println("Туннель", t.local, "остановился:", err)
		}
		p.shutdown()
		n.forgetTunnel(tr)
	}()
	fmt.Println("Туннель", t.local, "->", desc, "запущен")
	return tr, nil
}

func (n *node) forgetTunnel(tr *tunnelRun) {
	n.tmu.Lock()
	defer n.tmu.Unlock()
	for i, x := range n.tunnels {
		if x == tr {
			n.tunnels = append(n.tunnels[:i], n.tunnels[i+1:]...)
			return
		}
	}
}

// stopTunnel гасит туннель по локальному адресу, false - такого не запущено
func (n *node) stopTunnel(local string) bool {
	tr := n.findTunnel(local)
	if tr == nil {
		return false
	}
	n.forgetTunnel(tr)
	tr.pool.shutdown()
	fmt.Println("Туннель", local, "остановлен")
	return true
}

func (n *node) findTunnel(local string) *tunnelRun {
	n.tmu.Lock()
	defer n.tmu.Unlock()
	for _, x := range n.tunnels {
		if x.cfg.local == local {
			return x
		}
	}
	return nil
}

func (n *node) tunnelCount() int {
	n.tmu.Lock()
	defer n.tmu.Unlock()
	return len(n.tunnels)
}

func (n *node) startTunnels() {
	for _, t := range n.cfg.tunnels {
		if _, err := n.addTunnel(t); err != nil {
			fmt.Println("Туннель", t.local, "не запущен:", err)
		}
	}
}

func (n *node) persistLoop() {
	for range time.Tick(peersSaveEvery) {
		n.persist()
	}
}

func (n *node) bootstrapList() []relayHop {
	n.bmu.Lock()
	defer n.bmu.Unlock()
	return append([]relayHop(nil), n.bootstrap...)
}

func (n *node) addBootstrap(h relayHop) {
	n.bmu.Lock()
	n.bootstrap = append(n.bootstrap, h)
	n.bmu.Unlock()
	n.rt.update(dhtPeer{id: idFromKey(h.key), addr: h.addr, key: h.key})
	select {
	case n.kick <- struct{}{}:
	default:
	}
}

func (n *node) removeBootstrap(addr string) {
	n.bmu.Lock()
	var keep, gone []relayHop
	for _, h := range n.bootstrap {
		if h.addr == addr {
			gone = append(gone, h)
		} else {
			keep = append(keep, h)
		}
	}
	n.bootstrap = keep
	n.bmu.Unlock()
	for _, h := range gone {
		n.rt.remove(idFromKey(h.key))
	}
}
