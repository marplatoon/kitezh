package main

import (
	"encoding/binary"
	"errors"
	"io"
)

const aeadOverhead = 16

const maxFrameSize = 65535

const (
	cellSize	= 1024
	cellPlain	= cellSize - aeadOverhead
	cellHdr		= 3
	cellCap		= cellPlain - cellHdr
)

var errFrameTooLarge = errors.New("сообщение не влезает в один фрейм")

func writeFrame(w io.Writer, msg []byte) error {
	if len(msg) > maxFrameSize {
		return errFrameTooLarge
	}
	buf := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(buf[:2], uint16(len(msg)))
	copy(buf[2:], msg)
	_, err := w.Write(buf)
	return err
}

func readFrame(r io.Reader) ([]byte, error) {
	var length [2]byte
	if _, err := io.ReadFull(r, length[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint16(length[:])
	buf := make([]byte, size)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
