package main

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"time"

	"github.com/flynn/noise"
)

// Команды внутри relay-ячейки, отдельно от команд линка.
const (
	rcExtend    byte = 1 // продлить цепочку: адрес, ключ хопа и msg1
	rcExtended  byte = 2 // ответ на EXTEND: msg2
	rcData      byte = 3
	rcError     byte = 4 // текст ошибки
	rcDrop      byte = 5
	rcBegin     byte = 6 // открыть поток без передачи адреса
	rcConnected byte = 7
	rcEnd       byte = 8  // закрыть поток, в данных может быть причина
	rcSendme    byte = 9  // получатель записал flowAck ячеек
	rcDhtFind   byte = 10 // FIND_NODE: target (32 байта)
	rcDhtNodes  byte = 11 // ответ на FIND_NODE: список пиров
	// 12-14 (rcListen, rcListening, rcIncoming) объявлены в listener.go
)

// Параметры и обработчики, доступные цепочке.
type circuitCfg struct {
	cs        noise.CipherSuite
	kp        noise.DHKey
	allow     map[netip.AddrPort]bool
	onData    func(c *circuit, data []byte) // nil, если узел не конечный
	forward   string                        // адрес для потоков; пустая строка отключает их
	dht       *routingTable                 // nil отключает FIND_NODE и ANNOUNCE
	listeners *listenerRegistry             // nil, если нет слушателей за NAT
}

type circuit struct {
	cfg       circuitCfg
	in        peer
	hop       *hop
	out       *peer      // следующий узел; nil, пока цепочка не продлена
	mu        sync.Mutex // защищает запись в in
	smu       sync.Mutex // защищает streams
	streams   map[uint16]*flow
	listenKey string // ключ регистрации цепочки в слушателе
	keep      bool   // линк передан другой цепочке; handleCircuit его не закрывает
}

// Формат EXTEND: [длина адреса][адрес][ключ хопа][первое сообщение хендшейка].
func buildExtend(addr string, key, msg1 []byte) ([]byte, error) {
	if len(addr) == 0 || len(addr) > 255 || len(key) != keySize {
		return nil, errors.New("плохие параметры EXTEND")
	}
	out := append([]byte{byte(len(addr))}, addr...)
	out = append(out, key...)
	out = append(out, msg1...)
	if len(out) > relCap {
		return nil, errFrameTooLarge
	}
	return out, nil
}

func parseExtend(d []byte) (addr string, key, msg1 []byte, err error) {
	if len(d) < 1 {
		return "", nil, nil, errors.New("пустой EXTEND")
	}
	n := int(d[0])
	if n == 0 || len(d) <= 1+n+keySize {
		return "", nil, nil, errors.New("битый EXTEND")
	}
	return string(d[1 : 1+n]), d[1+n : 1+n+keySize], d[1+n+keySize:], nil
}

// Обрабатывает линк до закрытия цепочки и возвращает созданную цепочку.
func handleCircuit(p peer, cfg circuitCfg) *circuit {
	c := &circuit{cfg: cfg, in: p}
	defer func() {
		// Не закрываем линк, если его забрала цепочка слушателя.
		if !c.keep {
			p.conn.Close()
		}
	}()
	if err := c.create(); err != nil {
		// ANNOUNCE и ACCEPT - разовые запросы; EOF означает, что клиент закрыл линк.
		if !errors.Is(err, errLinkDone) && !errors.Is(err, io.EOF) {
			fmt.Println("Цепочка: не создана:", err)
		}
		return nil
	}
	c.run()
	return c
}

// Обрабатывает первую команду линка: создаёт хоп или выполняет разовый запрос.
func (c *circuit) create() error {
	c.in.conn.SetDeadline(time.Now().Add(connectTimeout))
	defer c.in.conn.SetDeadline(time.Time{})

	typ, payload, err := recvCmd(c.in)
	if err != nil {
		return err
	}
	switch typ {
	case cmdCreateFast:
		if len(c.in.secret) == 0 {
			return errors.New("у линка нет секрета")
		}
		if c.hop, err = newHop(c.in.secret); err != nil {
			return err
		}
		return sendCmd(c.in, cmdCreated, nil)
	case cmdCreate:
		msg2, h, err := hopAnswer(c.cfg.cs, c.cfg.kp, payload)
		if err != nil {
			return err
		}
		c.hop = h
		return sendCmd(c.in, cmdCreated, msg2)
	case cmdAnnounce:
		c.handleAnnounce(payload)
		return errLinkDone
	case cmdAccept:
		c.handleAccept(payload)
		return errLinkDone
	}
	return fmt.Errorf("ждали CREATE, пришло %d", typ)
}

// Читает ячейки от клиента, снимает свой слой и обрабатывает их или передаёт дальше.
func (c *circuit) run() {
	defer c.in.conn.Close()
	defer c.closeAll()
	defer c.dropListener()
	defer func() {
		if c.out != nil {
			c.out.conn.Close()
		}
	}()
	c.touch()
	for {
		typ, body, err := recvCmd(c.in)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				fmt.Println("Цепочка закрыта:", err)
			}
			return
		}
		if typ != cmdRelay || len(body) != cellCap {
			fmt.Println("Цепочка: плохая ячейка")
			return
		}
		c.hop.fwd.XORKeyStream(body, body)
		cmd, stream, data, ok := c.hop.open(body)
		switch {
		case ok:
			if err := c.handle(cmd, stream, data); err != nil {
				fmt.Println("Цепочка:", err)
				return
			}
		case c.out != nil:
			if err := sendCmd(*c.out, cmdRelay, body); err != nil {
				return
			}
		default:
			fmt.Println("Цепочка: ячейка не нам, а дальше некуда")
			return
		}
		c.touch()
	}
}

func (c *circuit) handle(cmd byte, stream uint16, data []byte) error {
	switch cmd {
	case rcExtend:
		return c.extend(data)
	case rcData:
		if stream != 0 {
			return c.streamData(stream, data)
		}
		if c.cfg.onData == nil {
			return errors.New("DATA на промежуточном узле")
		}
		c.cfg.onData(c, data)
		return nil
	case rcBegin:
		return c.beginStream(stream)
	case rcEnd:
		c.endStream(stream)
		return nil
	case rcSendme:
		c.streamSendme(stream)
		return nil
	case rcDhtFind:
		return c.dhtFind(data)
	case rcListen:
		return c.listen(data)
	case rcDrop:
		return nil
	}
	return fmt.Errorf("неизвестная команда %d", cmd)
}

// extend открывает линк до следующего узла, делает CREATE и возвращает
// клиенту msg2. Ошибки клиенту коротко, подробности в лог
func (c *circuit) extend(d []byte) error {
	if c.out != nil {
		return errors.New("цепочка уже продлена")
	}
	addr, key, msg1, err := parseExtend(d)
	if err != nil {
		return err
	}
	fail := func(why string, err error) error {
		fmt.Println("Цепочка: EXTEND к", addr, "не вышел:", why, err)
		return c.reply(rcError, 0, []byte(why))
	}
	// Символ "@" обозначает слушателя за NAT. Ключ передаётся в key, исходящего
	// подключения нет, поэтому проверка allow здесь не нужна.
	if addr == listenerAddr {
		return c.extendToListener(key, msg1, fail)
	}
	if c.cfg.allow != nil && !targetAllowed(c.cfg.allow, addr) {
		return fail("адрес не разрешён", nil)
	}
	fmt.Println("Цепочка: продлеваем к", addr)

	conn, err := dialUTLS(addr)
	if err != nil {
		return fail("не удалось подключиться", err)
	}
	conn.SetDeadline(time.Now().Add(handshakeTimeout))
	recv, send, _, err := handshakeClient(conn, c.cfg.cs, c.cfg.kp, key)
	if err != nil {
		conn.Close()
		return fail("хендшейк линка не прошёл", err)
	}
	outp := peer{conn: conn, send: send, recv: recv}
	if err := sendCmd(outp, cmdCreate, msg1); err != nil {
		conn.Close()
		return fail("CREATE не ушёл", err)
	}
	typ, msg2, err := recvCmd(outp)
	if err != nil || typ != cmdCreated {
		conn.Close()
		return fail("хоп не ответил на CREATE", err)
	}
	conn.SetDeadline(time.Time{})

	c.out = &outp
	go c.pumpBack(outp)
	return c.reply(rcExtended, 0, msg2)
}

// Передаёт ячейки от следующего узла обратно клиенту
func (c *circuit) pumpBack(out peer) {
	defer c.in.conn.Close() // оборвёт и цикл "вперёд"
	for {
		typ, body, err := recvCmd(out)
		if err != nil || typ != cmdRelay || len(body) != cellCap {
			return
		}
		if err := c.sendBack(body); err != nil {
			return
		}
		c.touch()
	}
}

// Шифрует и отправляет ячейку под одним замком, чтобы сохранить порядок гаммы
func (c *circuit) sendBack(body []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hop.back.XORKeyStream(body, body)
	return sendCmd(c.in, cmdRelay, body)
}

// Отправляет клиенту ячейку, сформированную этим хопом
func (c *circuit) reply(cmd byte, stream uint16, data []byte) error {
	b, err := c.hop.build(cmd, stream, data)
	if err != nil {
		return err
	}
	return c.sendBack(b)
}

func (c *circuit) touch() {
	d := time.Now().Add(relayIdleTimeout)
	c.in.conn.SetDeadline(d)
	if c.out != nil {
		c.out.conn.SetDeadline(d)
	}
}
