package main

import (
	"encoding/hex"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/flynn/noise"
)

const (
	cmdProbe  byte = 11
	cmdProbed byte = 12
)

const (
	probeOK   byte = 1
	probeFail byte = 0
	probeBusy byte = 2

	probeTimeout = 20 * time.Second
	reachAsk     = 3
	reachEvery   = 30 * time.Minute
	reachRetry   = time.Minute
)

const (
	reachUnknown = "unknown"
	reachOK      = "ok"
	reachNo      = "no"
	reachNone    = "none"
)

func probeTestMode() bool { return os.Getenv("KITEZH_PROBE_TEST") == "1" }

var probeLimit ipLimiter

func (c *circuit) handleProbe(d []byte) {
	if c.cfg.dht == nil {
		return
	}
	if len(d) < keySize+2 {
		fmt.Println("PROBE: битый запрос")
		return
	}
	key := append([]byte(nil), d[:keySize]...)
	port := int(d[keySize])<<8 | int(d[keySize+1])
	if port == 0 {
		return
	}
	ra, err := netip.ParseAddrPort(c.in.conn.RemoteAddr().String())
	if err != nil {
		return
	}
	ip := ra.Addr().Unmap()
	if extra := d[keySize+2:]; len(extra) > 0 {
		a, ok := netip.AddrFromSlice(extra)
		if !probeTestMode() || !ok {
			fmt.Println("PROBE: лишние данные в запросе, отказ")
			return
		}
		ip = a.Unmap()
	}
	if idFromKey(key) == c.cfg.dht.self {
		return
	}
	reply := func(res byte) {
		sendCmd(c.in, cmdProbed, append([]byte{res}, ip.AsSlice()...))
	}
	if !probeLimit.allow(ip) {
		fmt.Println("PROBE: слишком часто с", ip)
		reply(probeBusy)
		return
	}

	c.in.conn.SetDeadline(time.Now().Add(dialTimeout + handshakeTimeout + probeTimeout))
	res := probeFail
	conn, err := dialUTLS(netip.AddrPortFrom(ip, uint16(port)).String())
	if err == nil {
		conn.SetDeadline(time.Now().Add(handshakeTimeout))
		_, _, _, err = handshakeClient(conn, c.cfg.cs, c.cfg.kp, key)
		conn.Close()
		if err == nil {
			res = probeOK
		}
	}
	fmt.Println("PROBE: проверка", netip.AddrPortFrom(ip, uint16(port)), "результат", res)
	reply(res)
}

type probeResult struct {
	answered bool
	ok       bool
	ip       netip.Addr
}

func probePeer(cs noise.CipherSuite, kp noise.DHKey, p relayHop, port uint16, claim netip.Addr) (probeResult, error) {
	var out probeResult
	conn, err := dialUTLS(p.addr)
	if err != nil {
		return out, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(handshakeTimeout + dialTimeout + handshakeTimeout + probeTimeout))
	recv, send, _, err := handshakeClient(conn, cs, kp, p.key)
	if err != nil {
		return out, err
	}
	link := peer{conn: conn, send: send, recv: recv}
	d := append(append([]byte(nil), kp.Public...), byte(port>>8), byte(port))
	if claim.IsValid() {
		d = append(d, claim.AsSlice()...)
	}
	if err := sendCmd(link, cmdProbe, d); err != nil {
		return out, err
	}
	typ, resp, err := recvCmd(link)
	if err != nil {
		return out, err
	}
	if typ != cmdProbed || len(resp) < 1 {
		return out, fmt.Errorf("неожиданный ответ %d", typ)
	}
	if resp[0] == probeBusy {
		return out, fmt.Errorf("пир просит не так часто")
	}
	out.answered = true
	out.ok = resp[0] == probeOK
	if a, ok := netip.AddrFromSlice(resp[1:]); ok {
		out.ip = a.Unmap()
	}
	return out, nil
}

type reachInfo struct {
	mu       sync.Mutex
	state    string
	ip       string
	at       time.Time
	note     string
	busy     bool
	announce string
}

type reachSnap struct {
	State string
	IP    string
	At    time.Time
	Note  string
	Busy  bool
}

func (r *reachInfo) snapshot() reachSnap {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.state
	if st == "" {
		st = reachUnknown
	}
	return reachSnap{State: st, IP: r.ip, At: r.at, Note: r.note, Busy: r.busy}
}

func (r *reachInfo) begin() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.busy {
		return false
	}
	r.busy = true
	return true
}

func (r *reachInfo) end() {
	r.mu.Lock()
	r.busy = false
	r.mu.Unlock()
}

func (n *node) announceAddr() string {
	if n.cfg.noTransit {
		return ""
	}
	switch n.cfg.announce {
	case "":
		return ""
	case announceAuto:
		s := n.reach.snapshot()
		if s.State != reachOK || s.IP == "" {
			return ""
		}
		_, ps, err := net.SplitHostPort(n.cfg.listenAddr())
		if err != nil {
			return ""
		}
		return net.JoinHostPort(s.IP, ps)
	}
	return n.cfg.announce
}

func (n *node) showCard(last *string) {
	a := n.announceAddr()
	if a == "" || a == *last {
		return
	}
	*last = a
	fmt.Println("Визитка узла (Router Info): её вставляют другие в «NetDB» как стартового пира")
	fmt.Println(a + " " + hex.EncodeToString(n.kp.Public))
}

func (n *node) reachLoop(done <-chan struct{}) {
	if n.cfg.listenAddr() == "" {
		n.reach.mu.Lock()
		n.reach.state = reachNone
		n.reach.note = "порт для приёма не задан"
		if n.cfg.noTransit {
			n.reach.note = "transit выключен"
		}
		n.reach.mu.Unlock()
		return
	}
	<-done
	last := ""
	for {
		n.checkReach()
		n.showCard(&last)
		wait := reachEvery
		if n.reach.snapshot().State == reachUnknown {
			wait = reachRetry
		}
		time.Sleep(wait)
	}
}

func (n *node) checkReach() {
	if n.cfg.listenAddr() == "" || !n.reach.begin() {
		return
	}
	defer n.reach.end()

	_, ps, err := net.SplitHostPort(n.cfg.listenAddr())
	port, perr := strconv.Atoi(ps)
	if err != nil || perr != nil || port < 1 || port > 65535 {
		return
	}
	var claim netip.Addr
	if probeTestMode() {
		if host, _, err := net.SplitHostPort(n.cfg.listenAddr()); err == nil {
			if a, err := netip.ParseAddr(host); err == nil && !a.IsUnspecified() {
				claim = a
			}
		}
	}

	var pool []dhtPeer
	for _, p := range n.rt.all() {
		if p.id != n.self {
			pool = append(pool, p)
		}
	}
	rand.Shuffle(len(pool), func(i, j int) { pool[i], pool[j] = pool[j], pool[i] })
	if len(pool) > reachAsk {
		pool = pool[:reachAsk]
	}
	if len(pool) < 1 {
		n.setReach(reachUnknown, "", "в таблице мало пиров для проверки")
		return
	}

	need := 2
	if len(pool) == 1 {
		need = 1
	}

	res := make([]probeResult, len(pool))
	var wg sync.WaitGroup
	for i, p := range pool {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := probePeer(n.cs, n.kp, relayHop{addr: p.addr, key: p.key}, uint16(port), claim)
			if err != nil {
				fmt.Println("Доступность: пир", p.addr, "не помог:", err)
				return
			}
			res[i] = r
		}()
	}
	wg.Wait()

	answered, okN := 0, 0
	ips := map[netip.Addr]int{}
	for _, r := range res {
		if !r.answered {
			continue
		}
		answered++
		if r.ok {
			okN++
		}
		if r.ip.IsValid() {
			ips[r.ip]++
		}
	}
	note := fmt.Sprintf("ответили %d из %d", answered, len(pool))
	if answered < need {
		n.setReach(reachUnknown, "", fmt.Sprintf("%s: для решения нужно хотя бы %d", note, need))
		return
	}
	var best netip.Addr
	if len(ips) > 0 {
		var list []netip.Addr
		for a := range ips {
			list = append(list, a)
		}
		sort.Slice(list, func(i, j int) bool { return ips[list[i]] > ips[list[j]] })
		best = list[0]
	}
	ip := ""
	if best.IsValid() {
		ip = best.String()
	}
	switch {
	case okN*2 > answered:
		n.setReach(reachOK, ip, fmt.Sprintf("достучались %d из %d", okN, answered))
	case (answered-okN)*2 > answered:
		n.setReach(reachNo, ip, fmt.Sprintf("не достучались %d из %d", answered-okN, answered))
	default:
		n.setReach(reachUnknown, ip, note+": мнения разделились")
		return
	}

	if n.cfg.announce == announceAuto {
		n.reach.mu.Lock()
		same := n.reach.announce == ip
		n.reach.mu.Unlock()
		if okN*2 > answered && ip != "" && !same {
			n.announceAll()
			n.reach.mu.Lock()
			n.reach.announce = ip
			n.reach.mu.Unlock()
		}
	}
}

func (n *node) setReach(state, ip, note string) {
	n.reach.mu.Lock()
	changed := n.reach.state != state || n.reach.ip != ip
	n.reach.state, n.reach.ip, n.reach.note, n.reach.at = state, ip, note, time.Now()
	n.reach.mu.Unlock()
	if changed {
		switch state {
		case reachOK:
			fmt.Println("Доступность: узел виден из интернета, внешний IP", ip)
		case reachNo:
			fmt.Println("Доступность: узел НЕ виден из интернета (порт закрыт или закрыт NAT)")
		default:
			fmt.Println("Доступность: пока не ясно -", note)
		}
	}
}
