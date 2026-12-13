package main

import (
	"encoding/binary"
	"errors"
	"io"
)

const (
	cmdCreate	byte	= 5
	cmdCreated	byte	= 6
	cmdCreateFast	byte	= 7
	cmdRelay	byte	= 8
)

func sendCmd(p peer, typ byte, payload []byte) error {

	if len(payload) > cellCap {
		return errFrameTooLarge
	}
	msg := make([]byte, cellPlain)
	msg[0] = typ
	binary.BigEndian.PutUint16(msg[1:cellHdr], uint16(len(payload)))
	copy(msg[cellHdr:], payload)

	ct, err := p.send.Encrypt(nil, nil, msg)
	if err != nil {
		return err
	}
	_, err = p.conn.Write(ct)
	return err
}

func recvCmd(p peer) (byte, []byte, error) {
	ct := make([]byte, cellSize)
	if _, err := io.ReadFull(p.conn, ct); err != nil {
		return 0, nil, err
	}
	pt, err := p.recv.Decrypt(nil, nil, ct)
	if err != nil {
		return 0, nil, err
	}

	n := int(binary.BigEndian.Uint16(pt[1:cellHdr]))
	if n > cellCap {
		return 0, nil, errors.New("битая длина в ячейке")
	}
	return pt[0], pt[cellHdr : cellHdr+n], nil
}
