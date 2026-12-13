package main

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"math/big"
	"net"

	"github.com/flynn/noise"
)

const (
	padMin1, padMax1	= 120, 420
	padMin2, padMax2	= 300, 1200
	padMin3, padMax3	= 100, 400
)

func randomPad(lo, hi int) ([]byte, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(hi-lo+1)))
	if err != nil {
		return nil, err
	}
	b := make([]byte, lo+int(n.Int64()))
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

func handshakeServer(conn net.Conn, cs noise.CipherSuite, staticKeypair noise.DHKey) (recv, send *noise.CipherState, secret []byte, err error) {
	config := noise.Config{
		CipherSuite:	cs,
		Pattern:	noise.HandshakeXX,
		StaticKeypair:	staticKeypair,
		Initiator:	false,
	}

	hs, err := noise.NewHandshakeState(config)
	if err != nil {
		return nil, nil, nil, err
	}

	msg1, err := readFrame(conn)
	if err != nil {
		return nil, nil, nil, err
	}
	if _, _, _, err = hs.ReadMessage(nil, msg1); err != nil {
		return nil, nil, nil, err
	}
	fmt.Println("Получено handshake-сообщение 1 (-> e), байт:", len(msg1))

	pad2, err := randomPad(padMin2, padMax2)
	if err != nil {
		return nil, nil, nil, err
	}
	msg2, _, _, err := hs.WriteMessage(nil, pad2)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := writeFrame(conn, msg2); err != nil {
		return nil, nil, nil, err
	}
	fmt.Println("Отправлено handshake-сообщение 2 (<- e, ee, s, es), байт:", len(msg2))

	msg3, err := readFrame(conn)
	if err != nil {
		return nil, nil, nil, err
	}
	_, recvCS, sendCS, err := hs.ReadMessage(nil, msg3)
	if err != nil {
		return nil, nil, nil, err
	}
	fmt.Println("Получено handshake-сообщение 3 (-> s, se), байт:", len(msg3))
	fmt.Println("Handshake завершён, с:", conn.RemoteAddr())

	return recvCS, sendCS, layerSecret(hs.ChannelBinding(), recvCS, sendCS), nil
}

func handshakeClient(conn net.Conn, cs noise.CipherSuite, staticKeypair noise.DHKey, expectedPeer []byte) (recv, send *noise.CipherState, secret []byte, err error) {
	config := noise.Config{
		CipherSuite:	cs,
		Pattern:	noise.HandshakeXX,
		StaticKeypair:	staticKeypair,
		Initiator:	true,
	}

	hs, err := noise.NewHandshakeState(config)
	if err != nil {
		return nil, nil, nil, err
	}

	pad1, err := randomPad(padMin1, padMax1)
	if err != nil {
		return nil, nil, nil, err
	}
	msg1, _, _, err := hs.WriteMessage(nil, pad1)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := writeFrame(conn, msg1); err != nil {
		return nil, nil, nil, err
	}
	fmt.Println("Отправлено handshake-сообщение 1 (-> e), байт:", len(msg1))

	msg2, err := readFrame(conn)
	if err != nil {
		return nil, nil, nil, err
	}
	if _, _, _, err = hs.ReadMessage(nil, msg2); err != nil {
		return nil, nil, nil, err
	}
	fmt.Println("Получено handshake-сообщение 2 (<- e, ee, s, es), байт:", len(msg2))

	if expectedPeer != nil && !bytes.Equal(hs.PeerStatic(), expectedPeer) {
		return nil, nil, nil, fmt.Errorf("ключ собеседника не совпал с закреплённым: пришёл %x, ждали %x", hs.PeerStatic(), expectedPeer)
	}

	pad3, err := randomPad(padMin3, padMax3)
	if err != nil {
		return nil, nil, nil, err
	}
	msg3, sendCS, recvCS, err := hs.WriteMessage(nil, pad3)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := writeFrame(conn, msg3); err != nil {
		return nil, nil, nil, err
	}
	fmt.Println("Отправлено handshake-сообщение 3 (-> s, se), байт:", len(msg3))
	fmt.Println("Handshake завершён")

	return recvCS, sendCS, layerSecret(hs.ChannelBinding(), sendCS, recvCS), nil
}

func layerSecret(h []byte, ir, ri *noise.CipherState) []byte {
	kir, kri := ir.UnsafeKey(), ri.UnsafeKey()
	out := append([]byte{}, h...)
	out = append(out, kir[:]...)
	return append(out, kri[:]...)
}
