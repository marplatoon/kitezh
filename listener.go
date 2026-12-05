package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Как достучаться до узла за CGNAT. Сам он принимать соединения не может,
// зато может держать исходящее. Поэтому:
//  1. узел X строит цепочку до публичного релея R и шлёт rcListen со своим ключом.
//     R запоминает: "ключ X сидит на этой цепочке";
//  2. клиент строит цепочку до R и последним продлением просит адрес "@" с ключом X.
//     R вместо dial шлёт X по его цепочке rcIncoming с одноразовым токеном;
//  3. X открывает НОВОЕ исходящее соединение до R и первой командой шлёт cmdAccept
//     с этим токеном. R берёт это соединение как линк до следующего хопа и дальше
//     всё как обычное продление: CREATE, ключи хопа клиент<->X, цепочка
//
// X в итоге обычный хоп цепочки, просто линк до него открыт в обратную сторону.
const (
	rcListen    byte = 12 // слушатель просит релей держать его: в данных ключ, 32 байта
	rcListening byte = 13 // ответ: зарегистрирован
	rcIncoming  byte = 14 // релей слушателю: к тебе пришли, в данных токен
	cmdAccept   byte = 11 // линк: обратное соединение слушателя, в данных токен

	listenerAddr = "@" // "адрес" в EXTEND: идти не по ip, а к слушателю с этим ключом
	tokenSize    = 16
	maxListeners = 256 // сколько слушателей держит один релей
	extendWait   = 15 * time.Second
)

// listenerRegistry - кто сидит на этом релее и кто ждёт обратного соединения
type listenerRegistry struct {
	mu      sync.Mutex
	byKey   map[string]*circuit  // ключ слушателя -> его управляющая цепочка
	pending map[string]chan peer // токен -> тот, кто ждёт обратное соединение
}

func newListenerRegistry() *listenerRegistry {
	return &listenerRegistry{byKey: map[string]*circuit{}, pending: map[string]chan peer{}}
}

func (r *listenerRegistry) add(key []byte, c *circuit) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := string(key)
	if _, ok := r.byKey[k]; !ok && len(r.byKey) >= maxListeners {
		return errors.New("слишком много слушателей")
	}
	r.byKey[k] = c // старая регистрация с тем же ключом заменяется
	return nil
}

// удаляем, только если запись всё ещё наша: новая цепочка того же слушателя могла её заменить
func (r *listenerRegistry) remove(key string, c *circuit) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byKey[key] == c {
		delete(r.byKey, key)
	}
}

func (r *listenerRegistry) get(key []byte) *circuit {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.byKey[string(key)]
}

func (r *listenerRegistry) expect(token string) chan peer {
	ch := make(chan peer, 1)
	r.mu.Lock()
	r.pending[token] = ch
	r.mu.Unlock()
	return ch
}

func (r *listenerRegistry) forget(token string) {
	r.mu.Lock()
	delete(r.pending, token)
	r.mu.Unlock()
}

// deliver отдаёт пришедшее обратное соединение тому, кто его ждёт
func (r *listenerRegistry) deliver(token string, p peer) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	ch, ok := r.pending[token]
	if !ok {
		return false
	}
	delete(r.pending, token)
	ch <- p // буфер 1 и запись уже удалена, второй раз сюда не попасть
	return true
}

// --- сторона релея ---

// listen - узел просит держать его как слушателя. Ключ берём из данных: проверить,
// что он правда его, релей не может. Подделка не страшна: клиент закрепляет ключ в
// хендшейке хопа, чужак без приватного ключа его не пройдёт (но может занять место)
func (c *circuit) listen(d []byte) error {
	reg := c.cfg.listeners
	if reg == nil {
		return c.reply(rcError, 0, []byte("слушатели выключены"))
	}
	if len(d) != keySize {
		return errors.New("битый LISTEN")
	}
	if err := reg.add(d, c); err != nil {
		return c.reply(rcError, 0, []byte(err.Error()))
	}
	c.listenKey = string(d)
	fmt.Printf("Слушатель %x.. зарегистрирован\n", d[:4])
	return c.reply(rcListening, 0, nil)
}

// dropListener снимает регистрацию, когда управляющая цепочка умерла
func (c *circuit) dropListener() {
	if c.listenKey != "" && c.cfg.listeners != nil {
		c.cfg.listeners.remove(c.listenKey, c)
	}
}

// extendToListener - продление "@": ищем слушателя по ключу, зовём его
// rcIncoming и ждём обратное соединение. Дальше как обычный EXTEND
func (c *circuit) extendToListener(key, msg1 []byte, fail func(string, error) error) error {
	reg := c.cfg.listeners
	if reg == nil {
		return fail("слушатели выключены", nil)
	}
	l := reg.get(key)
	if l == nil {
		return fail("такого слушателя нет", nil)
	}
	token := make([]byte, tokenSize)
	if _, err := rand.Read(token); err != nil {
		return fail("нет случайности", err)
	}
	wait := reg.expect(string(token))
	defer reg.forget(string(token))

	if err := l.reply(rcIncoming, 0, token); err != nil {
		return fail("слушатель не отозвался", err)
	}
	var outp peer
	select {
	case outp = <-wait:
	case <-time.After(extendWait):
		return fail("слушатель не открыл обратное соединение", nil)
	}

	outp.conn.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := sendCmd(outp, cmdCreate, msg1); err != nil {
		outp.conn.Close()
		return fail("CREATE слушателю не ушёл", err)
	}
	typ, msg2, err := recvCmd(outp)
	if err != nil || typ != cmdCreated {
		outp.conn.Close()
		return fail("слушатель не ответил на CREATE", err)
	}
	outp.conn.SetDeadline(time.Time{})

	c.out = &outp
	go c.pumpBack(outp)
	return c.reply(rcExtended, 0, msg2)
}

// handleAccept - пришло обратное соединение слушателя. Токен знает только он
// (токен ушёл ему по зашифрованной цепочке). Линк отдаём тому, кто ждёт,
// и закрывать его уже нельзя: keep
func (c *circuit) handleAccept(d []byte) {
	reg := c.cfg.listeners
	if reg == nil || len(d) != tokenSize {
		return
	}
	if !reg.deliver(string(d), c.in) {
		fmt.Println("ACCEPT: токен неизвестен или просрочен")
		return
	}
	c.keep = true
}

// --- сторона узла за NAT ---

const listenRetry = 10 * time.Second

// holdListener держит регистрацию на релее r, пока узел жив. Упала цепочка - строим заново
func (n *node) holdListener(r relayHop) {
	for {
		err := n.listenOnce(r)
		fmt.Println("Слушатель на", r.addr, "остановился:", err, "- повтор через", listenRetry)
		time.Sleep(listenRetry)
	}
}

func (n *node) listenOnce(r relayHop) error {
	c, _, err := buildPlain(n.cs, n.kp, []relayHop{r})
	if err != nil {
		return err
	}
	defer c.link.conn.Close()

	if err := c.sendTo(0, rcListen, 0, n.kp.Public); err != nil {
		return err
	}
	c.link.conn.SetDeadline(time.Now().Add(chainTimeout))
	for registered := false; !registered; {
		from, cmd, _, data, err := c.recv()
		if err != nil {
			return err
		}
		if from != 0 {
			continue
		}
		switch cmd {
		case rcListening:
			registered = true
		case rcError:
			return fmt.Errorf("релей отказал: %s", data)
		}
	}
	c.link.conn.SetDeadline(time.Time{})
	fmt.Println("Слушатель зарегистрирован на", r.addr)

	// keepalive: и релей не закроет цепочку по простою, и NAT не забудет соединение
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		t := time.NewTimer(keepGap())
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if err := c.sendTo(0, rcDrop, 0, nil); err != nil {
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
			return err
		}
		if from == 0 && cmd == rcIncoming && len(data) == tokenSize {
			go n.acceptReverse(r, append([]byte(nil), data...))
		}
	}
}

// acceptReverse: к нам пришли. Открываем новое соединение до релея, представляемся
// токеном и отдаём линк в обычный handleCircuit: релей проведёт по нему CREATE
func (n *node) acceptReverse(r relayHop, token []byte) {
	conn, err := dialUTLS(r.addr)
	if err != nil {
		fmt.Println("Слушатель: до релея не достучаться:", err)
		return
	}
	conn.SetDeadline(time.Now().Add(chainTimeout))
	recv, send, secret, err := handshakeClient(conn, n.cs, n.kp, r.key)
	if err != nil {
		conn.Close()
		fmt.Println("Слушатель: хендшейк с релеем не прошёл:", err)
		return
	}
	p := peer{conn: conn, send: send, recv: recv, secret: secret}
	if err := sendCmd(p, cmdAccept, token); err != nil {
		conn.Close()
		fmt.Println("Слушатель: ACCEPT не ушёл:", err)
		return
	}
	conn.SetDeadline(time.Time{})
	handleCircuit(p, n.cc)
}
