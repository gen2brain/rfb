package rfb

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"io"
)

const (
	tightFill     = 8
	tightJPEG     = 9
	tightCopy     = 0
	tightPalette  = 1
	tightGradient = 2
	tightMinZlib  = 12
	tightMaxData  = 64 << 20
)

func (c *Conn) compact() (int, error) {
	n := 0

	for shift := 0; shift < 21; shift += 7 {
		b, err := c.r.ReadByte()
		if err != nil {
			return 0, err
		}

		if shift == 14 {
			return n | int(b)<<shift, nil
		}

		n |= int(b&0x7F) << shift

		if b&0x80 == 0 {
			break
		}
	}

	return n, nil
}

func (c *Conn) tightData(stream, size int) ([]byte, error) {
	out := make([]byte, size)

	if size < tightMinZlib {
		_, err := io.ReadFull(c.r, out)

		return out, err
	}

	n, err := c.compact()
	if err != nil {
		return nil, err
	}

	if n > tightMaxData {
		return nil, fmt.Errorf("%w: Tight data of %d bytes", ErrProtocol, n)
	}

	compressed := make([]byte, n)
	if _, err := io.ReadFull(c.r, compressed); err != nil {
		return nil, err
	}

	if c.tight[stream] == nil {
		c.tight[stream] = &inflater{}
	}

	if err := c.tight[stream].open(compressed); err != nil {
		return nil, err
	}

	if _, err := io.ReadFull(c.tight[stream].out, out); err != nil {
		return nil, fmt.Errorf("%w: Tight stream: %v", ErrProtocol, err)
	}

	return out, c.tight[stream].done()
}

func (c *Conn) tightRect(x, y, w, h int) error {
	control, err := c.r.ReadByte()
	if err != nil {
		return err
	}

	for i := range c.tight {
		if control&(1<<i) != 0 {
			c.tight[i] = nil
		}
	}

	kind := control >> 4

	switch {
	case kind == tightFill:
		b, err := c.read(3)
		if err != nil {
			return err
		}

		c.fill(x, y, w, h, []byte{b[2], b[1], b[0]})

		return nil
	case kind == tightJPEG:
		return c.tightJPEG(x, y, w, h)
	case kind > tightJPEG:
		return fmt.Errorf("%w: Tight type %d", ErrProtocol, kind)
	}

	stream := int(kind & 3)
	filter := byte(tightCopy)

	if kind&4 != 0 {
		if filter, err = c.r.ReadByte(); err != nil {
			return err
		}
	}

	switch filter {
	case tightCopy:
		data, err := c.tightData(stream, w*h*3)
		if err != nil {
			return err
		}

		for j := 0; j < h; j++ {
			dst := c.row(x, y+j, w)
			src := data[j*w*3:]

			for i := 0; i < w; i++ {
				dst[i*4], dst[i*4+1], dst[i*4+2] = src[i*3+2], src[i*3+1], src[i*3]
			}
		}
	case tightPalette:
		b, err := c.r.ReadByte()
		if err != nil {
			return err
		}

		count := int(b) + 1

		var palette [256][3]byte

		raw, err := c.read(count * 3)
		if err != nil {
			return err
		}

		for i := 0; i < count; i++ {
			palette[i] = [3]byte{raw[i*3+2], raw[i*3+1], raw[i*3]}
		}

		if count == 2 {
			stride := (w + 7) / 8

			data, err := c.tightData(stream, stride*h)
			if err != nil {
				return err
			}

			for j := 0; j < h; j++ {
				dst := c.row(x, y+j, w)

				for i := 0; i < w; i++ {
					p := &palette[data[j*stride+i/8]>>(7-i%8)&1]
					dst[i*4], dst[i*4+1], dst[i*4+2] = p[0], p[1], p[2]
				}
			}

			return nil
		}

		data, err := c.tightData(stream, w*h)
		if err != nil {
			return err
		}

		for j := 0; j < h; j++ {
			dst := c.row(x, y+j, w)

			for i := 0; i < w; i++ {
				index := int(data[j*w+i])
				if index >= count {
					return fmt.Errorf("%w: Tight palette index", ErrProtocol)
				}

				p := &palette[index]
				dst[i*4], dst[i*4+1], dst[i*4+2] = p[0], p[1], p[2]
			}
		}
	case tightGradient:
		data, err := c.tightData(stream, w*h*3)
		if err != nil {
			return err
		}

		above := make([]byte, w*3)
		line := make([]byte, w*3)

		for j := 0; j < h; j++ {
			dst := c.row(x, y+j, w)
			src := data[j*w*3:]

			for i := 0; i < w; i++ {
				for k := 0; k < 3; k++ {
					predicted := int(above[i*3+k])

					if i > 0 {
						predicted += int(line[(i-1)*3+k]) - int(above[(i-1)*3+k])
					}

					line[i*3+k] = src[i*3+k] + byte(min(max(predicted, 0), 255))
				}

				dst[i*4], dst[i*4+1], dst[i*4+2] = line[i*3+2], line[i*3+1], line[i*3]
			}

			above, line = line, above
		}
	default:
		return fmt.Errorf("%w: Tight filter %d", ErrProtocol, filter)
	}

	return nil
}

func (c *Conn) tightJPEG(x, y, w, h int) error {
	n, err := c.compact()
	if err != nil {
		return err
	}

	if n > tightMaxData {
		return fmt.Errorf("%w: JPEG of %d bytes", ErrProtocol, n)
	}

	data := make([]byte, n)
	if _, err := io.ReadFull(c.r, data); err != nil {
		return err
	}

	size, err := jpeg.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("%w: JPEG: %v", ErrProtocol, err)
	}

	if size.Width != w || size.Height != h {
		return fmt.Errorf("%w: JPEG of %dx%d for a %dx%d rectangle", ErrProtocol, size.Width, size.Height, w, h)
	}

	var img image.Image

	if c.jpeg != nil {
		img, err = c.jpeg(data)
	} else {
		img, err = jpeg.Decode(bytes.NewReader(data))
	}

	if err != nil {
		return fmt.Errorf("%w: JPEG: %v", ErrProtocol, err)
	}

	bounds := img.Bounds()
	if bounds.Dx() != w || bounds.Dy() != h {
		return fmt.Errorf("%w: JPEG of %dx%d for a %dx%d rectangle", ErrProtocol, bounds.Dx(), bounds.Dy(), w, h)
	}

	for j := 0; j < h; j++ {
		dst := c.row(x, y+j, w)

		switch m := img.(type) {
		case *image.RGBA:
			src := m.Pix[m.PixOffset(bounds.Min.X, bounds.Min.Y+j):]

			for i := 0; i < w; i++ {
				dst[i*4], dst[i*4+1], dst[i*4+2] = src[i*4+2], src[i*4+1], src[i*4]
			}
		case *image.YCbCr:
			for i := 0; i < w; i++ {
				at, ac := m.YOffset(bounds.Min.X+i, bounds.Min.Y+j), m.COffset(bounds.Min.X+i, bounds.Min.Y+j)
				r, g, b := color.YCbCrToRGB(m.Y[at], m.Cb[ac], m.Cr[ac])
				dst[i*4], dst[i*4+1], dst[i*4+2] = b, g, r
			}
		case *image.Gray:
			src := m.Pix[m.PixOffset(bounds.Min.X, bounds.Min.Y+j):]

			for i := 0; i < w; i++ {
				dst[i*4], dst[i*4+1], dst[i*4+2] = src[i], src[i], src[i]
			}
		default:
			for i := 0; i < w; i++ {
				r, g, b, _ := img.At(bounds.Min.X+i, bounds.Min.Y+j).RGBA()
				dst[i*4], dst[i*4+1], dst[i*4+2] = byte(b>>8), byte(g>>8), byte(r>>8)
			}
		}
	}

	return nil
}
