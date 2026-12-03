package rfb

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"io"
)

const (
	maxRects     = 1 << 16
	inflateSlack = 1 << 10
)

type inflater struct {
	in  bytes.Buffer
	out io.ReadCloser
}

func (z *inflater) open(compressed []byte) error {
	z.in.Write(compressed)

	if z.out == nil {
		out, err := zlib.NewReader(&z.in)
		if err != nil {
			return fmt.Errorf("%w: zlib: %v", ErrProtocol, err)
		}

		z.out = out
	}

	return nil
}

func (z *inflater) done() error {
	if z.in.Len() > inflateSlack {
		return fmt.Errorf("%w: %d compressed bytes left over", ErrProtocol, z.in.Len())
	}

	return nil
}

func (c *Conn) target(dst []byte, x, y, w int) {
	c.dst, c.cx, c.cy, c.cw = dst, x, y, w
}

func (c *Conn) update() error {
	b, err := c.read(3)
	if err != nil {
		return err
	}

	count := int(binary.BigEndian.Uint16(b[1:]))

	var changed []image.Rectangle

	flush := func() {
		if len(changed) > 0 {
			c.pending = append(c.pending, UpdateEvent{Rects: changed})
			changed = nil
		}
	}

	for i := 0; i < count; i++ {
		if b, err = c.read(12); err != nil {
			return err
		}

		x, y := int(binary.BigEndian.Uint16(b)), int(binary.BigEndian.Uint16(b[2:]))
		w, h := int(binary.BigEndian.Uint16(b[4:])), int(binary.BigEndian.Uint16(b[6:]))
		encoding := int32(binary.BigEndian.Uint32(b[8:]))

		switch encoding {
		case encLastRect:
			flush()

			return nil
		case encDesktopSize:
			flush()

			if err := c.resize(w, h); err != nil {
				return err
			}

			c.pending = append(c.pending, ResizeEvent{Width: w, Height: h})

			continue
		case encExtSize:
			flush()

			if b, err = c.read(4); err != nil {
				return err
			}

			if b, err = c.read(16 * int(b[0])); err != nil {
				return err
			}

			screen := make([]byte, 8)
			if len(b) >= 16 {
				copy(screen, b[:4])
				copy(screen[4:], b[12:16])
			}

			c.mu.Lock()
			c.screen = screen
			same := w == c.width && h == c.height
			c.mu.Unlock()

			if y != 0 || same {
				continue
			}

			if err := c.resize(w, h); err != nil {
				return err
			}

			c.pending = append(c.pending, ResizeEvent{Width: w, Height: h})

			continue
		case encCursor:
			ev, err := c.cursor(x, y, w, h)
			if err != nil {
				return err
			}

			c.pending = append(c.pending, ev)

			continue
		}

		if x+w > c.width || y+h > c.height {
			return fmt.Errorf("%w: rectangle %dx%d at %d,%d outside the %dx%d desktop", ErrProtocol, w, h, x, y, c.width, c.height)
		}

		if encoding == encCopyRect {
			if err := c.copyRect(x, y, w, h); err != nil {
				return err
			}
		} else {
			if need := w * h * 4; cap(c.canvas) < need {
				c.canvas = make([]byte, need)
			}

			c.target(c.canvas[:w*h*4], x, y, w)

			switch encoding {
			case encRaw:
				err = c.raw(x, y, w, h)
			case encRRE:
				err = c.rre(x, y, w, h)
			case encHextile:
				err = c.hextile(x, y, w, h)
			case encZRLE:
				err = c.zrleRect(x, y, w, h)
			case encTight:
				err = c.tightRect(x, y, w, h)
			default:
				err = fmt.Errorf("%w: encoding %d", ErrProtocol, encoding)
			}

			if err != nil {
				return err
			}

			c.mu.Lock()

			for j := 0; j < h; j++ {
				copy(c.pix[((y+j)*c.width+x)*4:((y+j)*c.width+x+w)*4], c.canvas[j*w*4:(j+1)*w*4])
			}

			c.mu.Unlock()
		}

		if w > 0 && h > 0 {
			changed = append(changed, image.Rect(x, y, x+w, y+h))
		}
	}

	flush()

	return nil
}

func (c *Conn) row(x, y, w int) []byte {
	at := ((y-c.cy)*c.cw + x - c.cx) * 4

	return c.dst[at : at+w*4]
}

func (c *Conn) fill(x, y, w, h int, pixel []byte) {
	if w <= 0 || h <= 0 {
		return
	}

	first := c.row(x, y, w)
	for i := 0; i < len(first); i += 4 {
		first[i], first[i+1], first[i+2] = pixel[0], pixel[1], pixel[2]
	}

	for j := 1; j < h; j++ {
		copy(c.row(x, y+j, w), first)
	}
}

func (c *Conn) raw(x, y, w, h int) error {
	for j := 0; j < h; j++ {
		if _, err := io.ReadFull(c.r, c.row(x, y+j, w)); err != nil {
			return err
		}
	}

	return nil
}

func (c *Conn) copyRect(x, y, w, h int) error {
	b, err := c.read(4)
	if err != nil {
		return err
	}

	sx, sy := int(binary.BigEndian.Uint16(b)), int(binary.BigEndian.Uint16(b[2:]))
	if sx+w > c.width || sy+h > c.height {
		return fmt.Errorf("%w: copy source outside the desktop", ErrProtocol)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.target(c.pix, 0, 0, c.width)
	defer c.target(nil, 0, 0, 0)

	if sy < y {
		for j := h - 1; j >= 0; j-- {
			copy(c.row(x, y+j, w), c.row(sx, sy+j, w))
		}
	} else {
		for j := 0; j < h; j++ {
			copy(c.row(x, y+j, w), c.row(sx, sy+j, w))
		}
	}

	return nil
}

func (c *Conn) rre(x, y, w, h int) error {
	b, err := c.read(8)
	if err != nil {
		return err
	}

	count := binary.BigEndian.Uint32(b)
	c.fill(x, y, w, h, b[4:])

	for ; count > 0; count-- {
		if b, err = c.read(12); err != nil {
			return err
		}

		sx, sy := int(binary.BigEndian.Uint16(b[4:])), int(binary.BigEndian.Uint16(b[6:]))
		sw, sh := int(binary.BigEndian.Uint16(b[8:])), int(binary.BigEndian.Uint16(b[10:]))

		if sx+sw > w || sy+sh > h {
			return fmt.Errorf("%w: RRE rectangle outside its area", ErrProtocol)
		}

		c.fill(x+sx, y+sy, sw, sh, b)
	}

	return nil
}

func (c *Conn) hextile(x, y, w, h int) error {
	var background, foreground [4]byte

	for ty := 0; ty < h; ty += 16 {
		th := min(16, h-ty)

		for tx := 0; tx < w; tx += 16 {
			tw := min(16, w-tx)

			flags, err := c.r.ReadByte()
			if err != nil {
				return err
			}

			if flags&1 != 0 {
				if err := c.raw(x+tx, y+ty, tw, th); err != nil {
					return err
				}

				continue
			}

			if flags&2 != 0 {
				if _, err := io.ReadFull(c.r, background[:]); err != nil {
					return err
				}
			}

			c.fill(x+tx, y+ty, tw, th, background[:])

			if flags&4 != 0 {
				if _, err := io.ReadFull(c.r, foreground[:]); err != nil {
					return err
				}
			}

			if flags&8 == 0 {
				continue
			}

			count, err := c.r.ReadByte()
			if err != nil {
				return err
			}

			for ; count > 0; count-- {
				color := foreground[:]

				if flags&16 != 0 {
					b, err := c.read(4)
					if err != nil {
						return err
					}

					color = b
				}

				var place [2]byte
				if _, err := io.ReadFull(c.r, place[:]); err != nil {
					return err
				}

				sx, sy := int(place[0]>>4), int(place[0]&15)
				sw, sh := int(place[1]>>4)+1, int(place[1]&15)+1

				if sx+sw > tw || sy+sh > th {
					return fmt.Errorf("%w: Hextile rectangle outside its tile", ErrProtocol)
				}

				c.fill(x+tx+sx, y+ty+sy, sw, sh, color)
			}
		}
	}

	return nil
}

func (c *Conn) zrleRect(x, y, w, h int) error {
	b, err := c.read(4)
	if err != nil {
		return err
	}

	n := binary.BigEndian.Uint32(b)
	if n > 64<<20 {
		return fmt.Errorf("%w: ZRLE data of %d bytes", ErrProtocol, n)
	}

	compressed := make([]byte, n)
	if _, err := io.ReadFull(c.r, compressed); err != nil {
		return err
	}

	if c.zrle == nil {
		c.zrle = &inflater{}
	}

	if err := c.zrle.open(compressed); err != nil {
		return err
	}

	if err := c.zrleTiles(c.zrle.out, x, y, w, h); err != nil {
		if errors.Is(err, ErrProtocol) {
			return err
		}

		return fmt.Errorf("%w: ZRLE stream: %v", ErrProtocol, err)
	}

	return c.zrle.done()
}

func (c *Conn) zrleTiles(in io.Reader, x, y, w, h int) error {

	var (
		palette [127][3]byte
		one     [1]byte
		buf     [64 * 64 * 3]byte
	)

	length := func(limit int) (int, error) {
		total := 1

		for {
			if _, err := io.ReadFull(in, one[:]); err != nil {
				return 0, err
			}

			total += int(one[0])

			if total > limit {
				return 0, fmt.Errorf("%w: ZRLE run past its tile", ErrProtocol)
			}

			if one[0] != 255 {
				return total, nil
			}
		}
	}

	for ty := 0; ty < h; ty += 64 {
		th := min(64, h-ty)

		for tx := 0; tx < w; tx += 64 {
			tw := min(64, w-tx)

			if _, err := io.ReadFull(in, one[:]); err != nil {
				return err
			}

			kind := int(one[0])
			size := kind & 127

			if kind != 128 && size > 0 && (kind < 17 || kind > 129) {
				if _, err := io.ReadFull(in, buf[:size*3]); err != nil {
					return err
				}

				for i := 0; i < size; i++ {
					copy(palette[i][:], buf[i*3:])
				}
			}

			switch {
			case kind == 0:
				if _, err := io.ReadFull(in, buf[:tw*th*3]); err != nil {
					return err
				}

				for j := 0; j < th; j++ {
					dst := c.row(x+tx, y+ty+j, tw)
					src := buf[j*tw*3:]

					for i := 0; i < tw; i++ {
						dst[i*4], dst[i*4+1], dst[i*4+2] = src[i*3], src[i*3+1], src[i*3+2]
					}
				}
			case kind == 1:
				c.fill(x+tx, y+ty, tw, th, palette[0][:])
			case kind >= 2 && kind <= 16:
				depth := 4

				switch {
				case kind == 2:
					depth = 1
				case kind <= 4:
					depth = 2
				}

				stride := (tw*depth + 7) / 8
				if _, err := io.ReadFull(in, buf[:stride*th]); err != nil {
					return err
				}

				for j := 0; j < th; j++ {
					dst := c.row(x+tx, y+ty+j, tw)
					src := buf[j*stride:]

					for i := 0; i < tw; i++ {
						index := int(src[i*depth/8]>>(8-depth-i*depth%8)) & (1<<depth - 1)
						if index >= kind {
							return fmt.Errorf("%w: ZRLE palette index", ErrProtocol)
						}

						dst[i*4], dst[i*4+1], dst[i*4+2] = palette[index][0], palette[index][1], palette[index][2]
					}
				}
			case kind == 128 || kind >= 130:
				at, total := 0, tw*th

				for at < total {
					var color []byte

					run := 1

					var err error

					if kind == 128 {
						if _, err := io.ReadFull(in, buf[:3]); err != nil {
							return err
						}

						color = buf[:3]

						if run, err = length(total - at); err != nil {
							return err
						}
					} else {
						if _, err := io.ReadFull(in, one[:]); err != nil {
							return err
						}

						index := int(one[0] & 127)
						if index >= size {
							return fmt.Errorf("%w: ZRLE palette index", ErrProtocol)
						}

						color = palette[index][:]

						if one[0]&128 != 0 {
							if run, err = length(total - at); err != nil {
								return err
							}
						}
					}

					if at+run > total {
						return fmt.Errorf("%w: ZRLE run past its tile", ErrProtocol)
					}

					for ; run > 0; run-- {
						dst := c.row(x+tx+at%tw, y+ty+at/tw, 1)
						dst[0], dst[1], dst[2] = color[0], color[1], color[2]
						at++
					}
				}
			default:
				return fmt.Errorf("%w: ZRLE tile type %d", ErrProtocol, kind)
			}
		}
	}

	return nil
}

func (c *Conn) cursor(hotX, hotY, w, h int) (Event, error) {
	if w > 1024 || h > 1024 {
		return nil, fmt.Errorf("%w: cursor of %dx%d", ErrProtocol, w, h)
	}

	pix := make([]byte, w*h*4)
	if _, err := io.ReadFull(c.r, pix); err != nil {
		return nil, err
	}

	stride := (w + 7) / 8

	mask := make([]byte, stride*h)
	if _, err := io.ReadFull(c.r, mask); err != nil {
		return nil, err
	}

	for j := 0; j < h; j++ {
		for i := 0; i < w; i++ {
			alpha := byte(0)
			if mask[j*stride+i/8]&(0x80>>(i%8)) != 0 {
				alpha = 255
			}

			pix[(j*w+i)*4+3] = alpha
		}
	}

	return CursorEvent{Width: w, Height: h, HotX: hotX, HotY: hotY, Pix: pix}, nil
}
