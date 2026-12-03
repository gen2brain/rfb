package rfb

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
)

const (
	clipText    = 1 << 0
	clipCaps    = 1 << 24
	clipRequest = 1 << 25
	clipPeek    = 1 << 26
	clipNotify  = 1 << 27
	clipProvide = 1 << 28

	clipLimit = 16 << 20
)

func (c *Conn) clipboard(flags uint32, payload []byte) error {
	msg := []byte{6, 0, 0, 0}
	msg = binary.BigEndian.AppendUint32(msg, uint32(-int32(4+len(payload))))
	msg = binary.BigEndian.AppendUint32(msg, flags)

	return c.send(append(msg, payload...))
}

func (c *Conn) provide() error {
	c.mu.Lock()
	text := strings.ReplaceAll(strings.ReplaceAll(c.clip, "\r\n", "\n"), "\n", "\r\n") + "\x00"
	c.mu.Unlock()

	var packed bytes.Buffer

	w := zlib.NewWriter(&packed)
	w.Write(binary.BigEndian.AppendUint32(nil, uint32(len(text))))
	w.Write([]byte(text))
	w.Close()

	return c.clipboard(clipProvide|clipText, packed.Bytes())
}

func (c *Conn) richClipboard(size int64) (Event, error) {
	if size < 4 || size > clipLimit {
		return nil, fmt.Errorf("%w: clipboard message of %d bytes", ErrProtocol, size)
	}

	body := make([]byte, size)
	if _, err := io.ReadFull(c.r, body); err != nil {
		return nil, err
	}

	flags, body := binary.BigEndian.Uint32(body), body[4:]

	switch {
	case flags&clipCaps != 0:
		c.mu.Lock()
		c.rich = true
		c.mu.Unlock()

		return nil, c.clipboard(clipCaps|clipText|clipRequest|clipPeek|clipNotify|clipProvide, []byte{0, 0, 0, 0})
	case flags&clipNotify != 0:
		if flags&clipText != 0 {
			return nil, c.clipboard(clipRequest|clipText, nil)
		}
	case flags&clipRequest != 0:
		if flags&clipText != 0 {
			return nil, c.provide()
		}
	case flags&clipPeek != 0:
		c.mu.Lock()
		have := c.clip != ""
		c.mu.Unlock()

		if have {
			return nil, c.clipboard(clipNotify|clipText, nil)
		}

		return nil, c.clipboard(clipNotify, nil)
	case flags&clipProvide != 0:
		if flags&clipText == 0 {
			return nil, nil
		}

		z, err := zlib.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, fmt.Errorf("%w: clipboard: %w", ErrProtocol, err)
		}

		plain, err := io.ReadAll(io.LimitReader(z, clipLimit+5))
		if err != nil && len(plain) < 4 {
			return nil, fmt.Errorf("%w: clipboard: %w", ErrProtocol, err)
		}

		if len(plain) < 4 {
			return nil, fmt.Errorf("%w: clipboard without a length", ErrProtocol)
		}

		n := binary.BigEndian.Uint32(plain)
		if int64(n) > int64(len(plain)-4) {
			return nil, fmt.Errorf("%w: clipboard text of %d bytes in %d", ErrProtocol, n, len(plain)-4)
		}

		text := strings.TrimRight(string(plain[4:4+n]), "\x00")

		return ClipboardEvent{Text: strings.ReplaceAll(text, "\r\n", "\n")}, nil
	}

	return nil, nil
}
