package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const (
	hsDefaultHops = 2
	hsRepublish   = 45 * time.Minute
	hsDescLife    = 2 * time.Hour
	hsRetryPub    = 30 * time.Second
	hsSlotRetry   = 5 * time.Second
	hsSlotRetryM  = 2 * time.Minute
)

type hsSlot struct {
	relay relayHop
	token []byte
	up    bool
}

type hsStatus struct {
	State     string
	Text      string
	Points    int
	Want      int
	Published int64
}

type hsService struct {
	n      *node
	key    string
	sk     *serviceKeys
	hops   int
	points int
	jitter time.Duration

	mu     sync.Mutex
	svcs   []serviceCfg
	slots  []hsSlot
	noPeer bool
	pubAt  time.Time
	pubErr string

	changed chan struct{}
	done    chan struct{}
	once    sync.Once
}

func (s *hsService) stopped() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

func (s *hsService) stop() {
	s.once.Do(func() { close(s.done) })
}

func (s *hsService) poke() {
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

func groupServices(svcs []serviceCfg) (map[string][]serviceCfg, []string) {
	groups := map[string][]serviceCfg{}
	var order []string
	for _, sv := range svcs {
		key := sv.key
		if key == "" {
			key = serviceKeyFile
		}
		if _, ok := groups[key]; !ok {
			order = append(order, key)
		}
		groups[key] = append(groups[key], sv)
	}
	return groups, order
}

func (n *node) setServices(svcs []serviceCfg) {
	groups, order := groupServices(svcs)
	n.hsMu.Lock()
	defer n.hsMu.Unlock()
	if n.hsvcs == nil {
		n.hsvcs = map[string]*hsService{}
	}
	for key, h := range n.hsvcs {
		if _, ok := groups[key]; !ok {
			h.stop()
			delete(n.hsvcs, key)
			fmt.Println("Сервисы: адрес из файла", key, "убран из списка, публикация остановлена")
		}
	}
	for _, key := range order {
		g := groups[key]
		hops, points := g[0].hops, g[0].points
		if hops < 1 {
			hops = hsDefaultHops
		}
		if points < 1 {
			points = hsDefaultPoints
		}
		if h := n.hsvcs[key]; h != nil {
			if h.hops == hops && h.points == points {
				h.mu.Lock()
				h.svcs = append([]serviceCfg(nil), g...)
				h.mu.Unlock()
				continue
			}
			h.stop()
			delete(n.hsvcs, key)
			fmt.Println("Сервисы: у адреса из файла", key, "изменились длина или точки входа, строю заново")
		}
		sk, err := loadOrCreateService(filepath.Join(n.svcDir, key))
		if err != nil {
			fmt.Println("Сервисы: адрес из файла", key, "не запущен, файл не прочитался:", err)
			continue
		}
		s := &hsService{
			n: n, key: key, sk: sk, hops: hops, points: points,
			svcs:    append([]serviceCfg(nil), g...),
			slots:   make([]hsSlot, points),
			changed: make(chan struct{}, 1),
			done:    make(chan struct{}),
		}
		if len(order) > 1 {

			s.jitter = time.Duration(randN(61)) * time.Second
		}
		n.hsvcs[key] = s
		for i := range s.slots {
			go s.holdSlot(i)
		}
		go s.publishLoop()
		fmt.Println("Сервис запущен, адрес", hsAddress(sk.edPub), "(файл", key+")")
	}
}

func (n *node) hsStatus(key string) hsStatus {
	n.hsMu.Lock()
	s := n.hsvcs[key]
	n.hsMu.Unlock()
	if s == nil {
		return hsStatus{State: "off", Text: "не запущен"}
	}
	return s.status()
}

func (n *node) otherPoints(self *hsService) map[string]bool {
	n.hsMu.Lock()
	list := make([]*hsService, 0, len(n.hsvcs))
	for _, h := range n.hsvcs {
		if h != self {
			list = append(list, h)
		}
	}
	n.hsMu.Unlock()
	m := map[string]bool{}
	for _, h := range list {
		h.mu.Lock()
		for _, sl := range h.slots {
			if sl.relay.addr != "" {
				m[sl.relay.addr] = true
			}
		}
		h.mu.Unlock()
	}
	return m
}

func (s *hsService) status() hsStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := hsStatus{Want: len(s.slots)}
	for _, sl := range s.slots {
		if sl.up {
			st.Points++
		}
	}
	if !s.pubAt.IsZero() {
		st.Published = s.pubAt.Unix()
	}
	switch {
	case st.Points == 0 && s.noPeer:
		st.State, st.Text = "wait", "ждёт пиров"
	case st.Points == 0:
		st.State, st.Text = "wait", "строю точки входа"
	case s.pubErr != "":
		st.State, st.Text = "error", "ошибка: адрес не опубликован ("+s.pubErr+")"
	case s.pubAt.IsZero():
		st.State, st.Text = "wait", fmt.Sprintf("публикую адрес, точек входа %d из %d", st.Points, st.Want)
	default:
		st.State, st.Text = "ok", fmt.Sprintf("опубликован, точек входа %d из %d", st.Points, st.Want)
	}
	return st
}

func (s *hsService) resolve(port uint16) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.svcs {
		if v.port == int(port) {
			return v.local
		}
	}
	return ""
}

func (s *hsService) setSlot(i int, sl hsSlot) {
	s.mu.Lock()
	s.slots[i] = sl
	s.mu.Unlock()
	s.poke()
}

func (s *hsService) busy(self int) map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := map[string]bool{}
	for i, sl := range s.slots {
		if i != self && sl.relay.addr != "" {
			m[sl.relay.addr] = true
		}
	}
	return m
}

func subnetKey(addr string) string {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return addr
	}
	a := ap.Addr().Unmap()
	if a.Is4() {
		b := a.As4()
		return fmt.Sprintf("%d.%d", b[0], b[1])
	}
	b := a.As16()
	return fmt.Sprintf("%x:%x", b[0:2], b[2:4])
}

func randN(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

func pickIntroPoints(n *node, want int, exclude map[string]bool) []relayHop {
	all := n.rt.all()
	sort.SliceStable(all, func(i, j int) bool { return all[i].seen.After(all[j].seen) })

	var cand []dhtPeer
	for _, p := range all {
		if !exclude[p.addr] {
			cand = append(cand, p)
		}
	}
	var out []relayHop
	used := map[string]bool{}
	for len(out) < want && len(cand) > 0 {
		limit := len(cand)
		if limit > 8 {
			limit = 8
		}
		i := randN(limit)
		p := cand[i]
		cand = append(cand[:i], cand[i+1:]...)
		sn := subnetKey(p.addr)
		if used[sn] {
			continue
		}
		used[sn] = true
		out = append(out, relayHop{addr: p.addr, key: p.key})
	}

	for _, p := range cand {
		if len(out) >= want {
			break
		}
		out = append(out, relayHop{addr: p.addr, key: p.key})
	}
	return out
}

func (s *hsService) holdSlot(i int) {
	fails := 0
	for !s.stopped() {
		up, err := s.runSlot(i)
		s.setSlot(i, hsSlot{})
		if up {
			fails = 0
		}
		fails++
		if err != nil && !s.stopped() {
			fmt.Println("Сервис: точка входа", i+1, "остановилась:", err)
		}
		wait := time.Duration(fails) * hsSlotRetry
		if wait > hsSlotRetryM {
			wait = hsSlotRetryM
		}
		select {
		case <-time.After(wait):
		case <-s.done:
			return
		}
	}
}

func (s *hsService) runSlot(i int) (bool, error) {
	n := s.n
	own := s.busy(i)
	others := n.otherPoints(s)
	both := make(map[string]bool, len(own)+len(others))
	for k := range own {
		both[k] = true
	}
	for k := range others {
		both[k] = true
	}
	rs := pickIntroPoints(n, 1, both)
	if len(rs) == 0 && len(others) > 0 {
		rs = pickIntroPoints(n, 1, own)
	}
	s.mu.Lock()
	s.noPeer = len(rs) == 0
	s.mu.Unlock()
	if len(rs) == 0 {
		return false, errors.New("нет подходящих пиров для точек входа: добавь стартовых пиров во вкладке «NetDB»")
	}
	relay := rs[0]
	hops, err := s.chainTo(relay)
	if err != nil {
		return false, err
	}
	c, _, err := buildPlain(n.cs, n.kp, hops)
	if err != nil {
		return false, err
	}
	defer c.link.conn.Close()

	last := len(hops) - 1
	token := make([]byte, tokenSize)
	if _, err := rand.Read(token); err != nil {
		return false, err
	}
	c.link.conn.SetDeadline(time.Now().Add(chainTimeout))
	if err := c.sendTo(last, rcRendRegister, 0, token); err != nil {
		return false, err
	}
	for registered := false; !registered; {
		from, cmd, _, data, err := c.recv()
		if err != nil {
			return false, err
		}
		if from != last {
			continue
		}
		switch cmd {
		case rcRendRegistered:
			registered = true
		case rcError:
			return false, fmt.Errorf("узел-посредник отказал: %s", data)
		}
	}
	c.link.conn.SetDeadline(time.Time{})
	s.setSlot(i, hsSlot{relay: relay, token: token, up: true})
	fmt.Println("Сервис: точка входа", i+1, "готова:", relay.addr)

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-s.done:
			c.link.conn.Close()
		case <-stop:
		}
	}()
	go func() {
		t := time.NewTimer(keepGap())
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if err := c.sendTo(last, rcDrop, 0, nil); err != nil {
					return
				}
				t.Reset(keepGap())
			case <-stop:
				return
			}
		}
	}()

	for {
		from, cmd, _, data, err := c.recv()
		if err != nil {
			return true, err
		}
		if from == last && cmd == rcRendIncoming && len(data) > joinIDSize {
			go s.accept(relay, append([]byte(nil), data...))
		}
	}
}

func (s *hsService) chainTo(relay relayHop) ([]relayHop, error) {
	if s.hops <= 1 {
		return []relayHop{relay}, nil
	}
	mids, err := pickHops(s.n.peerTable(), s.hops-1, relay.addr)
	if err != nil {
		return nil, errors.New("мало пиров для безопасного туннеля: добавь стартовых пиров во вкладке «NetDB» или подожди, пока узел найдёт других")
	}
	return append(mids, relay), nil
}

func (s *hsService) accept(relay relayHop, data []byte) {
	joinID, msg1 := data[:joinIDSize], data[joinIDSize:]
	msg2, e, err := hopAnswer(s.n.cs, s.sk.x, msg1)
	if err != nil {
		fmt.Println("Сервис: встреча отклонена, хендшейк не прошёл:", err)
		return
	}
	hops, err := s.chainTo(relay)
	if err != nil {
		fmt.Println("Сервис: встреча не вышла:", err)
		return
	}
	c, _, err := buildPlain(s.n.cs, s.n.kp, hops)
	if err != nil {
		fmt.Println("Сервис: цепочка для встречи не построилась:", err)
		return
	}
	defer c.link.conn.Close()
	payload := append(append([]byte(nil), joinID...), msg2...)
	if err := c.sendTo(len(hops)-1, rcRendAccept, 0, payload); err != nil {
		fmt.Println("Сервис: ACCEPT не ушёл:", err)
		return
	}
	s.serveE2E(c, e)
}

func (s *hsService) serveE2E(c *clientCircuit, e *hop) {
	ec := &circuit{hop: e, resolve: s.resolve}
	ec.sink = func(b []byte) error {
		c.wmu.Lock()
		defer c.wmu.Unlock()
		for i := len(c.hops) - 1; i >= 0; i-- {
			c.hops[i].fwd.XORKeyStream(b, b)
		}
		return sendCmd(c.link, cmdRelay, b)
	}
	defer ec.closeAll()
	for {
		typ, b, err := recvCmd(c.link)
		if err != nil || typ != cmdRelay || len(b) != cellCap {
			return
		}
		for _, h := range c.hops {
			h.back.XORKeyStream(b, b)
			if _, _, _, ok := h.open(b); ok {
				return
			}
		}
		e.fwd.XORKeyStream(b, b)
		cmd, stream, data, ok := e.open(b)
		if !ok {
			return
		}
		switch cmd {
		case rcBegin, rcData, rcEnd, rcSendme:
			if err := ec.handle(cmd, stream, data); err != nil {
				fmt.Println("Сервис:", err)
				return
			}
		case rcDrop:
		default:
			return
		}
	}
}

func (s *hsService) publishLoop() {
	retry := time.NewTimer(hsRepublish)
	defer retry.Stop()
	first := true
	for {
		select {
		case <-s.done:
			return
		case <-s.changed:

			wait := 3 * time.Second
			if first {
				wait += s.jitter
			}
			select {
			case <-time.After(wait):
			case <-s.done:
				return
			}
		case <-retry.C:
		}
		next := hsRepublish
		if err := s.publish(); err != nil {
			next = hsRetryPub
		} else {
			first = false
		}
		if !retry.Stop() {
			select {
			case <-retry.C:
			default:
			}
		}
		retry.Reset(next)
	}
}

func (s *hsService) publish() error {
	s.mu.Lock()
	var pts []hsPoint
	for _, sl := range s.slots {
		if sl.up {
			pts = append(pts, hsPoint{addr: sl.relay.addr, key: sl.relay.key, token: sl.token})
		}
	}
	s.mu.Unlock()
	if len(pts) == 0 {
		return errors.New("нет точек входа")
	}
	d := &hsDescriptor{xkey: s.sk.x.Public, expires: time.Now().Add(hsDescLife), points: pts, pub: s.sk.edPub}
	err := s.n.hsPut(s.sk, d)
	s.mu.Lock()
	if err != nil {
		s.pubErr = err.Error()
		fmt.Println("Сервис: адрес не опубликован:", err)
	} else {
		s.pubErr = ""
		s.pubAt = time.Now()
		fmt.Printf("Сервис: адрес опубликован, точек входа %d\n", len(pts))
	}
	s.mu.Unlock()
	return err
}
