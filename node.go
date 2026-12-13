package main

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/flynn/noise"
)

const handshakeTimeout = 5 * time.Second

type peer struct {
	conn		net.Conn
	send, recv	*noise.CipherState
	secret		[]byte
}

func acceptLoop(ln net.Listener, cs noise.CipherSuite, kp noise.DHKey, onPeer func(peer)) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			fmt.Println("Ошибка accept:", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		fmt.Println("Подключение принято от:", conn.RemoteAddr())
		go serveConn(conn, cs, kp, onPeer)
	}
}

func serveConn(conn net.Conn, cs noise.CipherSuite, kp noise.DHKey, onPeer func(peer)) {

	conn.SetDeadline(time.Now().Add(handshakeTimeout))

	recv, send, secret, err := handshakeServer(conn, cs, kp)
	if err != nil {
		fmt.Println("Хендшейк не прошёл (не наш протокол?):", err)
		conn.Close()
		return
	}
	conn.SetDeadline(time.Time{})

	onPeer(peer{conn: conn, send: send, recv: recv, secret: secret})
}

func newStdin() *bufio.Reader	{ return bufio.NewReader(os.Stdin) }
