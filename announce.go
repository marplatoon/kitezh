package main

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/flynn/noise"
)

const (
	cmdAnnounce	byte	= 9
	cmdAnnounced	byte	= 10
)

const (
	announceTimeout	= 20 * time.Second
	announceMinGap	= 30 * time.Second
	announceEvery	= 90 * time.Minute
	announceCount	= 5
)

var errLinkDone = errors.New("линк отработан")

func buildAnnounce(addr string, key []byte) ([]byte, error) {
	if len(addr) == 0 || len(addr) > 255 || len(key) != keySize {
		return nil, errors.New("плохие параметры ANNOUNCE")
	}
	out := append([]byte{byte(len(addr))}, addr...)
	return append(out, key...), nil
}

func parseAnnounce(d []byte) (addr string, key []byte, err error) {
	if len(d) < 1 {
		return "", nil, errors.New("пустой ANNOUNCE")
	}
	n := int(d[0])
	if n == 0 || len(d) != 1+n+keySize {
		return "", nil, errors.New("битый ANNOUNCE")
	}
	return string(d[1 : 1+n]), append([]byte(nil), d[1+n:]...), nil
}

type ipLimiter struct {
	mu	sync.Mutex
	last	map[netip.Addr]time.Time
}

var announceLimit ipLimiter

func (l *ipLimiter) allow(ip netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.last == nil {
		l.last = map[netip.Addr]time.Time{}
	}
	if len(l.last) > 4096 {
		for k, t := range l.last {
			if now.Sub(t) > announceMinGap {
				delete(l.last, k)
			}
		}
	}
	if t, ok := l.last[ip]; ok && now.Sub(t) < announceMinGap {
		return false
	}
	l.last[ip] = now
	return true
}

func (c *circuit) handleAnnounce(d []byte) {
	if c.cfg.dht == nil {
		return
	}
	addr, key, err := parseAnnounce(d)
	if err != nil {
		fmt.Println("ANNOUNCE:", err)
		return
	}
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		fmt.Println("ANNOUNCE: адрес не ip:порт:", addr)
		return
	}
	ra, err := netip.ParseAddrPort(c.in.conn.RemoteAddr().String())
	if err != nil {
		return
	}
	if ra.Addr().Unmap() != ap.Addr().Unmap() {
		fmt.Println("ANNOUNCE: заявлен", ap.Addr(), "а пришло с", ra.Addr(), "- отказ")
		return
	}
	if !announceLimit.allow(ap.Addr().Unmap()) {
		fmt.Println("ANNOUNCE: слишком часто с", ap.Addr(), "- отказ")
		return
	}
	id := idFromKey(key)
	if id == c.cfg.dht.self {
		return
	}

	c.in.conn.SetDeadline(time.Now().Add(dialTimeout + handshakeTimeout + announceTimeout))

	conn, err := dialUTLS(ap.String())
	if err != nil {
		fmt.Println("ANNOUNCE: до", ap, "не достучаться:", err)
		return
	}
	conn.SetDeadline(time.Now().Add(handshakeTimeout))
	_, _, _, err = handshakeClient(conn, c.cfg.cs, c.cfg.kp, key)
	conn.Close()
	if err != nil {
		fmt.Println("ANNOUNCE: обратная проверка", ap, "не прошла:", err)
		return
	}

	c.cfg.dht.update(dhtPeer{id: id, addr: ap.String(), key: key})
	if err := sendCmd(c.in, cmdAnnounced, nil); err != nil {
		return
	}
	fmt.Println("ANNOUNCE: принят", ap)
}

func announceTo(cs noise.CipherSuite, kp noise.DHKey, p relayHop, addr string) error {
	d, err := buildAnnounce(addr, kp.Public)
	if err != nil {
		return err
	}
	conn, err := dialUTLS(p.addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(announceTimeout))

	recv, send, _, err := handshakeClient(conn, cs, kp, p.key)
	if err != nil {
		return err
	}
	link := peer{conn: conn, send: send, recv: recv}
	if err := sendCmd(link, cmdAnnounce, d); err != nil {
		return err
	}
	typ, _, err := recvCmd(link)
	if err != nil {
		return err
	}
	if typ != cmdAnnounced {
		return fmt.Errorf("неожиданный ответ %d", typ)
	}
	return nil
}

func (n *node) announceAll() {
	self := n.announceAddr()
	if self == "" {
		return
	}
	seen := map[string]bool{self: true}
	var targets []relayHop
	add := func(h relayHop) {
		if !seen[h.addr] {
			seen[h.addr] = true
			targets = append(targets, h)
		}
	}
	for _, h := range n.bootstrapList() {
		add(h)
	}
	for _, p := range n.rt.closest(n.self, announceCount) {
		add(relayHop{addr: p.addr, key: p.key})
	}
	if len(targets) == 0 {
		fmt.Println("Анонс: некому, в таблице пусто")
		return
	}
	for _, h := range targets {
		if err := announceTo(n.cs, n.kp, h, self); err != nil {
			fmt.Println("Анонс у", h.addr, "не прошёл:", err)
			continue
		}
		fmt.Println("Анонс у", h.addr, "принят")
	}
}
