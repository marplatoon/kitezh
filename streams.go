package main

import (
	"errors"
	"fmt"
	"net"
)

const maxStreams = 64

func (c *circuit) getFlow(id uint16) *flow {
	c.smu.Lock()
	defer c.smu.Unlock()
	return c.streams[id]
}

func (c *circuit) beginStream(id uint16, data []byte) error {
	forward := c.cfg.forward
	if c.resolve != nil {
		forward = ""
		if len(data) == 2 {
			forward = c.resolve(uint16(data[0])<<8 | uint16(data[1]))
		}
		if forward == "" {
			return c.reply(rcEnd, id, []byte("на этом адресе нет такого порта"))
		}
	}
	if forward == "" {
		return c.reply(rcEnd, id, []byte("потоки выключены"))
	}
	if id == 0 {
		return errors.New("BEGIN с потоком 0")
	}
	c.smu.Lock()
	_, dup := c.streams[id]
	full := len(c.streams) >= maxStreams
	c.smu.Unlock()
	if dup {
		return errors.New("такой поток уже есть")
	}
	if full {
		return c.reply(rcEnd, id, []byte("слишком много потоков"))
	}

	conn, err := net.DialTimeout("tcp", forward, connectTimeout)
	if err != nil {
		fmt.Println("Поток", id, "не открылся:", err)
		return c.reply(rcEnd, id, []byte("не удалось подключиться"))
	}
	f := newFlow(conn)
	c.smu.Lock()
	if c.streams == nil {
		c.streams = map[uint16]*flow{}
	}
	c.streams[id] = f
	c.smu.Unlock()
	if err := c.reply(rcConnected, id, nil); err != nil {
		return err
	}
	fmt.Println("Поток", id, "открыт")
	go c.pumpStream(id, f)
	go f.writeLoop(
		func() error { return c.reply(rcSendme, id, nil) },
		func(notify bool) {
			if c.dropStream(id) && notify {
				c.reply(rcEnd, id, nil)
			}
		},
	)
	return nil
}

func (c *circuit) streamData(id uint16, data []byte) error {
	f := c.getFlow(id)
	if f == nil {
		return nil
	}
	if !f.push(data) {
		if c.dropStream(id) {
			return c.reply(rcEnd, id, []byte("окно превышено"))
		}
	}
	return nil
}

func (c *circuit) streamSendme(id uint16) {
	if f := c.getFlow(id); f != nil {
		f.release(flowAck)
	}
}

func (c *circuit) endStream(id uint16) {
	f := c.getFlow(id)
	if f == nil {
		return
	}
	if !f.finish() {
		c.dropStream(id)
	}
}

func (c *circuit) pumpStream(id uint16, f *flow) {
	buf := make([]byte, relCap)
	for {
		n, err := f.conn.Read(buf)
		if n > 0 {
			if !f.acquire() {
				return
			}
			if c.reply(rcData, id, buf[:n]) != nil {
				c.dropStream(id)
				return
			}
		}
		if err != nil {
			if c.dropStream(id) {
				c.reply(rcEnd, id, nil)
			}
			return
		}
	}
}

func (c *circuit) dropStream(id uint16) bool {
	c.smu.Lock()
	f, ok := c.streams[id]
	delete(c.streams, id)
	c.smu.Unlock()
	if ok {
		fmt.Println("Поток", id, "закрыт")
		f.close()
	}
	return ok
}

func (c *circuit) closeAll() {
	c.smu.Lock()
	for id, f := range c.streams {
		f.close()
		delete(c.streams, id)
	}
	c.smu.Unlock()
}
