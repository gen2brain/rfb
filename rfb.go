// Package rfb is a client for the RFB protocol of VNC servers.
package rfb

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"io"
	"net"
	"sync"
	"time"
)

var (
	// ErrAuth is returned when the server rejects the credentials.
	ErrAuth = errors.New("rfb: authentication failed")
	// ErrSecurity is returned when the server offers no security type the client can use.
	ErrSecurity = errors.New("rfb: no usable security type")
	// ErrTLS is returned when the encrypted channel cannot be set up, for example for a certificate that is not trusted.
	ErrTLS = errors.New("rfb: TLS failed")
	// ErrResize is returned by SetSize when the server cannot change the size of its desktop.
	ErrResize = errors.New("rfb: the server does not resize its desktop")
	// ErrProtocol is returned when the server sends something the protocol does not allow.
	ErrProtocol = errors.New("rfb: protocol error")
)

// Config says how to connect.
type Config struct {
	// User is needed by servers that log in accounts, such as macOS Screen Sharing.
	User string
	// Password returns the password when the server asks for one.
	Password func() (string, error)
	// TLS configures the encrypted logins (VeNCrypt with certificates); nil checks the certificate against the system roots.
	TLS *tls.Config
	// Exclusive asks the server to disconnect other viewers.
	Exclusive bool
	// JPEG decodes the JPEG pictures of the Tight encoding; nil uses image/jpeg.
	JPEG JPEGDecoder
	// Dial replaces the plain TCP dial, for example to go through a tunnel.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
}

// JPEGDecoder decodes one JPEG picture.
type JPEGDecoder func(data []byte) (image.Image, error)

// Event is something the server sent: UpdateEvent, ResizeEvent, CursorEvent, BellEvent or ClipboardEvent.
type Event any

// UpdateEvent lists the areas of the frame that changed.
type UpdateEvent struct {
	Rects []image.Rectangle
}

// ResizeEvent tells the new size of the desktop; the frame was replaced by an empty one.
type ResizeEvent struct {
	Width, Height int
}

// CursorEvent carries the pointer shape, 4 bytes per pixel in the order B, G, R, A.
type CursorEvent struct {
	Width, Height int
	HotX, HotY    int
	Pix           []byte
}

// BellEvent is the bell of the remote desktop.
type BellEvent struct{}

// ClipboardEvent carries text copied on the remote desktop.
type ClipboardEvent struct {
	Text string
}

// Conn is a connection to a VNC server.
type Conn struct {
	nc net.Conn
	r  *bufio.Reader

	write sync.Mutex

	mu     sync.Mutex
	pix    []byte
	width  int
	height int

	pending []Event
	rearm   func()
	host    string
	jpeg    JPEGDecoder
	screen  []byte
	rich    bool
	clip    string
	plain   bool
	secure  bool
	name    string
	version int
	zrle    *inflater
	tight   [4]*inflater
	scratch []byte
	canvas  []byte
	dst     []byte
	cx, cy  int
	cw      int
}

const (
	encRaw         = 0
	encCopyRect    = 1
	encRRE         = 2
	encHextile     = 5
	encTight       = 7
	encZRLE        = 16
	encCursor      = -239
	encDesktopSize = -223
	encExtSize     = -308
	encClipboard   = -1063131698
	encLastRect    = -224
	encQuality     = -32
	encCompress    = -256
)

const (
	jpegQuality   = 8
	compressLevel = 6
)

const (
	handshakeTimeout = 30 * time.Second
	maxPixels        = 64 << 20
)

// Dial connects to address, logs in and asks for the first frame.
func Dial(ctx context.Context, address string, cfg *Config) (*Conn, error) {
	if cfg == nil {
		cfg = &Config{}
	}

	dial := cfg.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}

	nc, err := dial(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}

	host, _, _ := net.SplitHostPort(address)

	c, err := newConn(ctx, nc, cfg, host, false)
	if errors.Is(err, errSubtype) {
		nc.Close()

		if nc, err = dial(ctx, "tcp", address); err != nil {
			return nil, err
		}

		c, err = newConn(ctx, nc, cfg, host, true)
	}

	if err != nil {
		nc.Close()

		return nil, err
	}

	return c, nil
}

// Secure reports whether the connection is encrypted with TLS.
func (c *Conn) Secure() bool { return c.secure }

// NewConn logs in over an open connection and asks for the first frame; certificate logins need Config.TLS.ServerName.
func NewConn(ctx context.Context, nc net.Conn, cfg *Config) (*Conn, error) {
	return newConn(ctx, nc, cfg, "", false)
}

func newConn(ctx context.Context, nc net.Conn, cfg *Config, host string, plain bool) (*Conn, error) {
	if cfg == nil {
		cfg = &Config{}
	}

	c := &Conn{nc: nc, r: bufio.NewReaderSize(nc, 64<<10), host: host, plain: plain, jpeg: cfg.JPEG}

	c.rearm = func() {
		deadline := time.Now().Add(handshakeTimeout)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}

		if ctx.Err() != nil {
			deadline = time.Now()
		}

		nc.SetDeadline(deadline)
	}

	c.rearm()

	stop := context.AfterFunc(ctx, func() { nc.SetDeadline(time.Now()) })

	if err := c.handshake(cfg); err != nil {
		stop()

		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		return nil, err
	}

	if !stop() {
		return nil, ctx.Err()
	}

	nc.SetDeadline(time.Time{})

	return c, nil
}

func (c *Conn) read(n int) ([]byte, error) {
	if cap(c.scratch) < n {
		c.scratch = make([]byte, n)
	}

	b := c.scratch[:n]
	if _, err := io.ReadFull(c.r, b); err != nil {
		return nil, err
	}

	return b, nil
}

func (c *Conn) send(b []byte) error {
	c.write.Lock()
	defer c.write.Unlock()

	_, err := c.nc.Write(b)

	return err
}

func (c *Conn) reason() string {
	b, err := c.read(4)
	if err != nil {
		return ""
	}

	n := binary.BigEndian.Uint32(b)
	if n > 4096 {
		return ""
	}

	text, err := c.read(int(n))
	if err != nil {
		return ""
	}

	return string(text)
}

func (c *Conn) handshake(cfg *Config) error {
	b, err := c.read(12)
	if err != nil {
		return err
	}

	var major, minor int
	if _, err := fmt.Sscanf(string(b), "RFB %03d.%03d\n", &major, &minor); err != nil || major != 3 {
		return fmt.Errorf("%w: server version %q", ErrProtocol, b)
	}

	switch {
	case minor >= 8:
		c.version = 8
	case minor == 7:
		c.version = 7
	default:
		c.version = 3
	}

	if err := c.send(fmt.Appendf(nil, "RFB 003.%03d\n", c.version)); err != nil {
		return err
	}

	kind, err := c.security(cfg)
	if err != nil {
		return err
	}

	if err := c.authenticate(kind, cfg); err != nil {
		return err
	}

	if kind != secNone || c.version == 8 {
		b, err := c.read(4)
		if err != nil {
			return err
		}

		if binary.BigEndian.Uint32(b) != 0 {
			if c.version == 8 {
				if text := c.reason(); text != "" {
					return fmt.Errorf("%w: %s", ErrAuth, text)
				}
			}

			return ErrAuth
		}
	}

	shared := byte(1)
	if cfg.Exclusive {
		shared = 0
	}

	if err := c.send([]byte{shared}); err != nil {
		return err
	}

	if b, err = c.read(24); err != nil {
		return err
	}

	width, height := int(binary.BigEndian.Uint16(b)), int(binary.BigEndian.Uint16(b[2:]))

	n := binary.BigEndian.Uint32(b[20:])
	if n > 1<<16 {
		return fmt.Errorf("%w: desktop name of %d bytes", ErrProtocol, n)
	}

	if b, err = c.read(int(n)); err != nil {
		return err
	}

	c.name = string(b)

	if err := c.resize(width, height); err != nil {
		return err
	}

	format := []byte{0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0}
	if err := c.send(format); err != nil {
		return err
	}

	encodings := []int32{encTight, encZRLE, encHextile, encCopyRect, encRRE, encRaw, encCursor, encDesktopSize, encExtSize, encClipboard, encLastRect,
		encQuality + jpegQuality, encCompress + compressLevel}
	msg := []byte{2, 0, 0, byte(len(encodings))}

	for _, e := range encodings {
		msg = binary.BigEndian.AppendUint32(msg, uint32(e))
	}

	if err := c.send(msg); err != nil {
		return err
	}

	return c.request(false)
}

func (c *Conn) resize(width, height int) error {
	if width < 0 || height < 0 || int64(width)*int64(height) > maxPixels {
		return fmt.Errorf("%w: desktop of %dx%d", ErrProtocol, width, height)
	}

	c.mu.Lock()
	c.width, c.height = width, height
	c.pix = make([]byte, width*height*4)
	c.mu.Unlock()

	return nil
}

func (c *Conn) request(incremental bool) error {
	c.mu.Lock()
	width, height := c.width, c.height
	c.mu.Unlock()

	msg := []byte{3, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	if incremental {
		msg[1] = 1
	}

	binary.BigEndian.PutUint16(msg[6:], uint16(width))
	binary.BigEndian.PutUint16(msg[8:], uint16(height))

	return c.send(msg)
}

// Name returns the name of the remote desktop.
func (c *Conn) Name() string { return c.name }

// Size returns the size of the remote desktop in pixels.
func (c *Conn) Size() (width, height int) {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.width, c.height
}

// Frame calls f with the picture of the desktop, 4 bytes per pixel in the order B, G, R and an unused byte; f must not call methods of c.
func (c *Conn) Frame(f func(pix []byte, width, height int)) {
	c.mu.Lock()
	defer c.mu.Unlock()

	f(c.pix, c.width, c.height)
}

// Refresh asks the server to send the whole desktop again.
func (c *Conn) Refresh() error { return c.request(false) }

// Key presses or releases the key with the X11 keysym.
func (c *Conn) Key(keysym uint32, down bool) error {
	msg := []byte{4, 0, 0, 0, 0, 0, 0, 0}
	if down {
		msg[1] = 1
	}

	binary.BigEndian.PutUint32(msg[4:], keysym)

	return c.send(msg)
}

// Pointer moves the pointer; buttons has bit 0 for the left button, 1 middle, 2 right, 3 and 4 for the wheel.
func (c *Conn) Pointer(x, y int, buttons uint8) error {
	msg := []byte{5, buttons, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(msg[2:], uint16(max(x, 0)))
	binary.BigEndian.PutUint16(msg[4:], uint16(max(y, 0)))

	return c.send(msg)
}

// SetClipboard gives the remote desktop the text to paste; characters outside Latin-1 become question marks.
func (c *Conn) SetClipboard(text string) error {
	c.mu.Lock()
	c.clip = text
	rich := c.rich
	c.mu.Unlock()

	if rich {
		return c.clipboard(clipNotify|clipText, nil)
	}

	msg := []byte{6, 0, 0, 0, 0, 0, 0, 0}

	for _, r := range text {
		if r > 0xFF {
			r = '?'
		}

		msg = append(msg, byte(r))
	}

	binary.BigEndian.PutUint32(msg[4:], uint32(len(msg)-8))

	return c.send(msg)
}

// SetSize asks the server to change its desktop to the size; a ResizeEvent follows when it does.
func (c *Conn) SetSize(width, height int) error {
	c.mu.Lock()
	screen := c.screen
	c.mu.Unlock()

	if screen == nil {
		return ErrResize
	}

	if width < 1 || height < 1 || width > 0xFFFF || height > 0xFFFF {
		return fmt.Errorf("%w: size %dx%d", ErrResize, width, height)
	}

	msg := []byte{251, 0, byte(width >> 8), byte(width), byte(height >> 8), byte(height), 1, 0}
	msg = append(msg, screen[:4]...)
	msg = append(msg, 0, 0, 0, 0, byte(width>>8), byte(width), byte(height>>8), byte(height))
	msg = append(msg, screen[4:]...)

	return c.send(msg)
}

// Close ends the connection.
func (c *Conn) Close() error { return c.nc.Close() }

// Receive waits for the next thing the server sends and applies picture updates to the frame.
func (c *Conn) Receive() (Event, error) {
	for {
		if len(c.pending) > 0 {
			ev := c.pending[0]
			c.pending = c.pending[1:]

			return ev, nil
		}

		kind, err := c.r.ReadByte()
		if err != nil {
			return nil, err
		}

		switch kind {
		case 0:
			if err := c.update(); err != nil {
				return nil, err
			}

			if err := c.request(true); err != nil {
				return nil, err
			}
		case 1:
			b, err := c.read(5)
			if err != nil {
				return nil, err
			}

			if _, err := c.r.Discard(int(binary.BigEndian.Uint16(b[3:])) * 6); err != nil {
				return nil, err
			}
		case 2:
			return BellEvent{}, nil
		case 3:
			b, err := c.read(7)
			if err != nil {
				return nil, err
			}

			n := binary.BigEndian.Uint32(b[3:])

			if size := -int64(int32(n)); size > 0 {
				ev, err := c.richClipboard(size)
				if err != nil {
					return nil, err
				}

				if ev != nil {
					return ev, nil
				}

				continue
			}

			if n > clipLimit {
				return nil, fmt.Errorf("%w: clipboard of %d bytes", ErrProtocol, n)
			}

			text := make([]byte, n)
			if _, err := io.ReadFull(c.r, text); err != nil {
				return nil, err
			}

			runes := make([]rune, len(text))
			for i, ch := range text {
				runes[i] = rune(ch)
			}

			return ClipboardEvent{Text: string(runes)}, nil
		default:
			return nil, fmt.Errorf("%w: message type %d", ErrProtocol, kind)
		}
	}
}
