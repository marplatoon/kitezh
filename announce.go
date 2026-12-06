package main

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/flynn/noise"
)

// Команды линка. ANNOUNCE отправляется напрямую: узел в любом случае открывает
// свой IP для входящих соединений.
const (
	cmdAnnounce  byte = 9  // [длина адреса][адрес][ключ]: адрес для входящих соединений
	cmdAnnounced byte = 10 // анонс принят, данных нет
)

const (
	announceTimeout = 20 * time.Second // сколько клиент ждёт ответа
	announceMinGap  = 30 * time.Second // минимальный интервал между анонсами с одного IP
	announceEvery   = 90 * time.Minute // как часто нода анонсирует себя заново
	announceCount   = 5                // число ближайших пиров, которым отправляем анонс
)

// errLinkDone сообщает handleCircuit, что разовый линк обработан и цепочку
// создавать не нужно.
var errLinkDone = errors.New("линк отработан")

// Формирует анонс в формате записи пира: [длина адреса][адрес][ключ].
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

// Ограничивает частоту анонсов с одного IP: каждый из них требует обратного подключения.
type ipLimiter struct {
	mu   sync.Mutex
	last map[netip.Addr]time.Time
}

var announceLimit ipLimiter

func (l *ipLimiter) allow(ip netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.last == nil {
		l.last = map[netip.Addr]time.Time{}
	}
	if len(l.last) > 4096 { // удаляем записи, срок ограничения для которых истёк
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

// Проверяет, что заявленный IP совпадает с адресом соединения, затем подключается
// обратно и сверяет ключ через Noise. Пир сохраняется только после обеих проверок;
// причину отказа отправителю не сообщаем.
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

	// Обратная проверка может занять время, поэтому продлеваем дедлайн линка,
	// установленный при create, чтобы успеть отправить ответ.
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

// Отправляет узлу p анонс с нашим внешним адресом и статическим ключом.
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

// Отправляет анонс bootstrap-узлам и ближайшим к нашему ID пирам.
// Если адрес announce не задан (или при announce auto узел пока не виден из интернета),
// нода себя не публикует.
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
