package main

import (
	"net"
	"sync"
)

const (
	flowWindow	= 4096
	flowAck		= 256
)

type flow struct {
	conn	net.Conn
	in	chan []byte
	sem	chan struct{}
	done	chan struct{}
	once	sync.Once
}

func newFlow(conn net.Conn) *flow {
	return &flow{
		conn:	conn,
		in:	make(chan []byte, flowWindow),
		sem:	make(chan struct{}, flowWindow),
		done:	make(chan struct{}),
	}
}

func (f *flow) acquire() bool {
	select {
	case f.sem <- struct{}{}:
		return true
	case <-f.done:
		return false
	}
}

func (f *flow) release(n int) {
	for i := 0; i < n; i++ {
		select {
		case <-f.sem:
		default:
			return
		}
	}
}

func (f *flow) push(data []byte) bool {
	b := make([]byte, len(data))
	copy(b, data)
	select {
	case f.in <- b:
		return true
	default:
		return false
	}
}

func (f *flow) finish() bool {
	select {
	case f.in <- nil:
		return true
	default:
		return false
	}
}

func (f *flow) writeLoop(ack func() error, end func(notify bool)) {
	got := 0
	for {
		select {
		case b := <-f.in:
			if b == nil {
				end(false)
				return
			}
			if _, err := f.conn.Write(b); err != nil {
				end(true)
				return
			}
			got++
			if got%flowAck == 0 && ack() != nil {
				end(false)
				return
			}
		case <-f.done:
			return
		}
	}
}

func (f *flow) close() {
	f.once.Do(func() {
		close(f.done)
		f.conn.Close()
	})
}
