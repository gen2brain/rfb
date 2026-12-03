package rfb

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"crypto/aes"
	"crypto/des"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"image"
	"image/jpeg"
	"io"
	"math/big"
	"math/bits"
	mrand "math/rand/v2"
	"net"
	"runtime"
	"testing"
	"time"
)

type server struct {
	t        *testing.T
	nc       net.Conn
	version  string
	types    []byte
	user     string
	password string
	subs     []uint32
	cert     *tls.Certificate
	width    int
	height   int
	zw       *zlib.Writer
	zbuf     bytes.Buffer
	tw       [4]*zlib.Writer
	tbuf     [4]bytes.Buffer
}

func (s *server) read(n int) []byte {
	b := make([]byte, n)
	if _, err := io.ReadFull(s.nc, b); err != nil {
		panic(err)
	}

	return b
}

func (s *server) challenge() bool {
	challenge := make([]byte, 16)
	rand.Read(challenge)
	s.nc.Write(challenge)

	var key [8]byte
	for i := 0; i < 8 && i < len(s.password); i++ {
		key[i] = bits.Reverse8(s.password[i])
	}

	block, _ := des.NewCipher(key[:])
	want := make([]byte, 16)
	block.Encrypt(want, challenge)
	block.Encrypt(want[8:], challenge[8:])

	return bytes.Equal(s.read(16), want)
}

func certificate(t *testing.T, host string) (*tls.Certificate, *x509.CertPool) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)

	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

func (s *server) handshake() bool {
	s.nc.Write([]byte(s.version))
	s.read(12)

	old := s.version == "RFB 003.003\n"
	kind := s.types[0]

	if old {
		s.nc.Write([]byte{0, 0, 0, kind})
	} else {
		s.nc.Write(append([]byte{byte(len(s.types))}, s.types...))
		kind = s.read(1)[0]
	}

	ok := true

	switch kind {
	case secVNC:
		ok = s.challenge()
	case secVeNCrypt:
		s.nc.Write([]byte{0, 2})

		if v := s.read(2); v[0] != 0 || v[1] != 2 {
			s.t.Errorf("VeNCrypt version %v", v)
		}

		list := []byte{0, byte(len(s.subs))}
		for _, sub := range s.subs {
			list = binary.BigEndian.AppendUint32(list, sub)
		}

		s.nc.Write(list)

		sub := binary.BigEndian.Uint32(s.read(4))

		if sub >= subX509None {
			s.nc.Write([]byte{1})

			secure := tls.Server(s.nc, &tls.Config{Certificates: []tls.Certificate{*s.cert}})
			if err := secure.Handshake(); err != nil {
				return false
			}

			s.nc = secure
		}

		switch sub {
		case secVNC, subX509VNC:
			ok = s.challenge()
		case subPlain, subX509Plain:
			head := s.read(8)
			user := string(s.read(int(binary.BigEndian.Uint32(head))))
			pass := string(s.read(int(binary.BigEndian.Uint32(head[4:]))))
			ok = user == s.user && pass == s.password
		}
	case secApple:
		prime, _ := rand.Prime(rand.Reader, 512)
		private, _ := rand.Int(rand.Reader, prime)
		generator := big.NewInt(2)
		public := new(big.Int).Exp(generator, private, prime).FillBytes(make([]byte, 64))

		s.nc.Write(append(append([]byte{0, 2, 0, 64}, prime.FillBytes(make([]byte, 64))...), public...))

		in := s.read(128 + 64)
		shared := new(big.Int).Exp(new(big.Int).SetBytes(in[128:]), private, prime).FillBytes(make([]byte, 64))
		key := md5.Sum(shared)
		block, _ := aes.NewCipher(key[:])

		plain := make([]byte, 128)
		for i := 0; i < 128; i += 16 {
			block.Decrypt(plain[i:], in[i:])
		}

		user, _, _ := bytes.Cut(plain[:64], []byte{0})
		pass, _, _ := bytes.Cut(plain[64:], []byte{0})
		ok = string(user) == s.user && string(pass) == s.password
	}

	if kind != secNone || !old && s.version != "RFB 003.007\n" {
		if !ok {
			s.nc.Write([]byte{0, 0, 0, 1})

			if !old && s.version != "RFB 003.007\n" {
				s.nc.Write(append([]byte{0, 0, 0, 5}, "wrong"...))
			}

			return false
		}

		s.nc.Write([]byte{0, 0, 0, 0})
	}

	s.read(1)

	init := make([]byte, 24)
	binary.BigEndian.PutUint16(init, uint16(s.width))
	binary.BigEndian.PutUint16(init[2:], uint16(s.height))
	init[4], init[5], init[7] = 32, 24, 1
	binary.BigEndian.PutUint32(init[20:], 4)
	s.nc.Write(append(init, "test"...))

	if msg := s.read(20); msg[0] != 0 || msg[4] != 32 || msg[14] != 16 || msg[15] != 8 || msg[16] != 0 {
		s.t.Errorf("pixel format %v", msg)
	}

	head := s.read(4)
	s.read(4 * int(binary.BigEndian.Uint16(head[2:])))

	if msg := s.read(10); msg[0] != 3 || msg[1] != 0 {
		s.t.Errorf("first request %v", msg)
	}

	return true
}

func rectHead(x, y, w, h int, encoding int32) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b, uint16(x))
	binary.BigEndian.PutUint16(b[2:], uint16(y))
	binary.BigEndian.PutUint16(b[4:], uint16(w))
	binary.BigEndian.PutUint16(b[6:], uint16(h))
	binary.BigEndian.PutUint32(b[8:], uint32(encoding))

	return b
}

func (s *server) update(rects ...[]byte) {
	msg := []byte{0, 0, 0, byte(len(rects))}
	if len(rects) > 1 && bytes.Equal(rects[len(rects)-1][8:12], rectHead(0, 0, 0, 0, encLastRect)[8:]) {
		msg[3] = 255
	}

	for _, r := range rects {
		msg = append(msg, r...)
	}

	s.nc.Write(msg)

	if req := s.read(10); req[0] != 3 || req[1] != 1 {
		s.t.Errorf("request after an update: %v", req)
	}
}

func pixel(img []byte, width, x, y int) []byte {
	return img[(y*width+x)*4 : (y*width+x)*4+4]
}

func rawRect(img []byte, width, x, y, w, h int) []byte {
	out := rectHead(x, y, w, h, encRaw)
	for j := 0; j < h; j++ {
		out = append(out, img[((y+j)*width+x)*4:((y+j)*width+x+w)*4]...)
	}

	return out
}

func hextileRect(img []byte, width, x, y, w, h int, mode int) []byte {
	out := rectHead(x, y, w, h, encHextile)

	for ty := 0; ty < h; ty += 16 {
		for tx := 0; tx < w; tx += 16 {
			tw, th := min(16, w-tx), min(16, h-ty)

			if mode == 0 {
				out = append(out, 1)
				for j := 0; j < th; j++ {
					out = append(out, img[((y+ty+j)*width+x+tx)*4:((y+ty+j)*width+x+tx+tw)*4]...)
				}

				continue
			}

			background := pixel(img, width, x+tx, y+ty)

			var subs []byte

			count := 0

			for j := 0; j < th; j++ {
				for i := 0; i < tw; i++ {
					if p := pixel(img, width, x+tx+i, y+ty+j); !bytes.Equal(p[:3], background[:3]) {
						subs = append(subs, p...)
						subs = append(subs, byte(i<<4|j), 0)
						count++
					}
				}
			}

			if count > 255 {
				panic("too many subrectangles")
			}

			out = append(out, 2|8|16)
			out = append(out, background...)
			out = append(out, byte(count))
			out = append(out, subs...)
		}
	}

	return out
}

func rreRect(img []byte, width, x, y, w, h int) []byte {
	out := rectHead(x, y, w, h, encRRE)
	background := pixel(img, width, x, y)

	var subs []byte

	count := 0

	for j := 0; j < h; j++ {
		for i := 0; i < w; i++ {
			if p := pixel(img, width, x+i, y+j); !bytes.Equal(p[:3], background[:3]) {
				subs = append(subs, p...)
				subs = binary.BigEndian.AppendUint16(subs, uint16(i))
				subs = binary.BigEndian.AppendUint16(subs, uint16(j))
				subs = append(subs, 0, 1, 0, 1)
				count++
			}
		}
	}

	out = binary.BigEndian.AppendUint32(out, uint32(count))
	out = append(out, background...)

	return append(out, subs...)
}

func runLength(out []byte, n int) []byte {
	n--

	for n >= 255 {
		out = append(out, 255)
		n -= 255
	}

	return append(out, byte(n))
}

func (s *server) zrleRect(img []byte, width, x, y, w, h int, mode int) []byte {
	if s.zw == nil {
		s.zw = zlib.NewWriter(&s.zbuf)
	}

	var plain []byte

	for ty := 0; ty < h; ty += 64 {
		for tx := 0; tx < w; tx += 64 {
			tw, th := min(64, w-tx), min(64, h-ty)

			var (
				pixels  [][]byte
				palette [][]byte
				indexes []int
			)

			for j := 0; j < th; j++ {
				for i := 0; i < tw; i++ {
					p := pixel(img, width, x+tx+i, y+ty+j)[:3]
					pixels = append(pixels, p)

					found := -1

					for k, q := range palette {
						if bytes.Equal(p, q) {
							found = k
						}
					}

					if found < 0 {
						found = len(palette)
						palette = append(palette, p)
					}

					indexes = append(indexes, found)
				}
			}

			switch {
			case mode == 1 && len(palette) == 1:
				plain = append(plain, 1)
				plain = append(plain, palette[0]...)
			case mode == 1 && len(palette) <= 16:
				depth := 4

				switch {
				case len(palette) == 2:
					depth = 1
				case len(palette) <= 4:
					depth = 2
				}

				plain = append(plain, byte(len(palette)))
				for _, p := range palette {
					plain = append(plain, p...)
				}

				for j := 0; j < th; j++ {
					row := make([]byte, (tw*depth+7)/8)
					for i := 0; i < tw; i++ {
						row[i*depth/8] |= byte(indexes[j*tw+i]) << (8 - depth - i*depth%8)
					}

					plain = append(plain, row...)
				}
			case mode == 2:
				plain = append(plain, 128)

				for i := 0; i < len(pixels); {
					run := 1
					for i+run < len(pixels) && bytes.Equal(pixels[i], pixels[i+run]) {
						run++
					}

					plain = append(plain, pixels[i]...)
					plain = runLength(plain, run)
					i += run
				}
			case mode == 3 && len(palette) >= 2 && len(palette) <= 127:
				plain = append(plain, byte(128+len(palette)))
				for _, p := range palette {
					plain = append(plain, p...)
				}

				for i := 0; i < len(indexes); {
					run := 1
					for i+run < len(indexes) && indexes[i] == indexes[i+run] {
						run++
					}

					if run == 1 {
						plain = append(plain, byte(indexes[i]))
					} else {
						plain = append(plain, byte(indexes[i])|128)
						plain = runLength(plain, run)
					}

					i += run
				}
			default:
				plain = append(plain, 0)
				for _, p := range pixels {
					plain = append(plain, p...)
				}
			}
		}
	}

	s.zbuf.Reset()
	s.zw.Write(plain)
	s.zw.Flush()

	out := rectHead(x, y, w, h, encZRLE)
	out = binary.BigEndian.AppendUint32(out, uint32(s.zbuf.Len()))

	return append(out, s.zbuf.Bytes()...)
}

func compactLength(out []byte, n int) []byte {
	if n < 0x80 {
		return append(out, byte(n))
	}

	if n < 0x4000 {
		return append(out, byte(n)|0x80, byte(n>>7))
	}

	return append(out, byte(n)|0x80, byte(n>>7)|0x80, byte(n>>14))
}

func (s *server) tightData(out []byte, stream int, plain []byte) []byte {
	if len(plain) < tightMinZlib {
		return append(out, plain...)
	}

	if s.tw[stream] == nil {
		s.tw[stream] = zlib.NewWriter(&s.tbuf[stream])
	}

	s.tbuf[stream].Reset()
	s.tw[stream].Write(plain)
	s.tw[stream].Flush()

	out = compactLength(out, s.tbuf[stream].Len())

	return append(out, s.tbuf[stream].Bytes()...)
}

func (s *server) tightRect(img []byte, width, x, y, w, h int, mode string, stream int, reset bool) []byte {
	out := rectHead(x, y, w, h, encTight)
	control := byte(stream << 4)

	if reset {
		control |= 1 << stream
		s.tw[stream] = nil
	}

	var rgb []byte

	for j := 0; j < h; j++ {
		for i := 0; i < w; i++ {
			p := pixel(img, width, x+i, y+j)
			rgb = append(rgb, p[2], p[1], p[0])
		}
	}

	switch mode {
	case "fill":
		return append(out, tightFill<<4, rgb[0], rgb[1], rgb[2])
	case "jpeg":
		rgba := image.NewRGBA(image.Rect(0, 0, w, h))
		for i := 0; i < w*h; i++ {
			rgba.Pix[i*4], rgba.Pix[i*4+1], rgba.Pix[i*4+2], rgba.Pix[i*4+3] = rgb[i*3], rgb[i*3+1], rgb[i*3+2], 255
		}

		var buf bytes.Buffer

		jpeg.Encode(&buf, rgba, &jpeg.Options{Quality: 95})

		out = append(out, tightJPEG<<4)
		out = compactLength(out, buf.Len())

		return append(out, buf.Bytes()...)
	case "copy":
		return s.tightData(append(out, control), stream, rgb)
	case "explicit copy":
		return s.tightData(append(out, control|0x40, tightCopy), stream, rgb)
	case "palette":
		var (
			palette []byte
			indexes []byte
		)

		for i := 0; i < len(rgb); i += 3 {
			found := -1

			for k := 0; k < len(palette); k += 3 {
				if bytes.Equal(palette[k:k+3], rgb[i:i+3]) {
					found = k / 3
				}
			}

			if found < 0 {
				found = len(palette) / 3
				palette = append(palette, rgb[i:i+3]...)
			}

			indexes = append(indexes, byte(found))
		}

		out = append(out, control|0x40, tightPalette, byte(len(palette)/3-1))
		out = append(out, palette...)

		if len(palette) == 6 {
			stride := (w + 7) / 8
			packed := make([]byte, stride*h)

			for j := 0; j < h; j++ {
				for i := 0; i < w; i++ {
					packed[j*stride+i/8] |= indexes[j*w+i] << (7 - i%8)
				}
			}

			indexes = packed
		}

		return s.tightData(out, stream, indexes)
	case "gradient":
		residual := make([]byte, len(rgb))

		for j := 0; j < h; j++ {
			for i := 0; i < w; i++ {
				for k := 0; k < 3; k++ {
					predicted := 0

					if j > 0 {
						predicted = int(rgb[((j-1)*w+i)*3+k])
					}

					if i > 0 {
						predicted += int(rgb[(j*w+i-1)*3+k])

						if j > 0 {
							predicted -= int(rgb[((j-1)*w+i-1)*3+k])
						}
					}

					residual[(j*w+i)*3+k] = rgb[(j*w+i)*3+k] - byte(min(max(predicted, 0), 255))
				}
			}
		}

		return s.tightData(append(out, control|0x40, tightGradient), stream, residual)
	}

	panic(mode)
}

func TestTight(t *testing.T) {
	const width, height = 150, 100

	s := &server{version: "RFB 003.008\n", types: []byte{secNone}, width: width, height: height}

	c, err := connect(t, s, nil)
	if err != nil {
		t.Fatal(err)
	}

	smooth := make([]byte, width*height*4)
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			copy(smooth[(y*width+x)*4:], []byte{byte(x), byte(y * 2), byte(x + y)})
		}
	}

	steps := []struct {
		name   string
		img    []byte
		mode   string
		stream int
		reset  bool
		w, h   int
	}{
		{"fill", picture(width, height, 1), "fill", 0, false, width, height},
		{"copy", picture(width, height, 0), "copy", 0, false, width, height},
		{"copy on the same stream", picture(width, height, 7), "copy", 0, false, width, height},
		{"explicit copy on another stream", picture(width, height, 0), "explicit copy", 3, false, width, height},
		{"copy after a reset", picture(width, height, 0), "copy", 0, true, width, height},
		{"copy too small for zlib", picture(width, height, 0), "copy", 1, false, 3, 1},
		{"2 colors", picture(width, height, 2), "palette", 1, false, width, height},
		{"2 colors, odd width", picture(width, height, 2), "palette", 1, false, 13, 7},
		{"40 colors", picture(width, height, 40), "palette", 2, false, width, height},
		{"256 colors", picture(width, height, 256), "palette", 2, false, width, height},
		{"11 bytes are not compressed", picture(width, height, 0), "palette", 2, false, 11, 1},
		{"12 bytes are compressed", picture(width, height, 0), "palette", 2, false, 12, 1},
		{"gradient", smooth, "gradient", 2, false, width, height},
		{"gradient of noise", picture(width, height, 0), "gradient", 1, false, 31, 17},
		{"jpeg", smooth, "jpeg", 0, false, 64, 48},
	}

	go func() {
		defer func() { recover() }()

		for _, step := range steps {
			s.update(s.tightRect(step.img, width, 0, 0, step.w, step.h, step.mode, step.stream, step.reset))
		}

		bad := append(rectHead(0, 0, 4, 4, encTight), 0xA0)
		s.nc.Write(append([]byte{0, 0, 0, 1}, bad...))
	}()

	for _, step := range steps {
		ev, err := c.Receive()
		if err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}

		if u, ok := ev.(UpdateEvent); !ok || len(u.Rects) != 1 || u.Rects[0] != image.Rect(0, 0, step.w, step.h) {
			t.Fatalf("%s: event %+v", step.name, ev)
		}

		c.Frame(func(pix []byte, _, _ int) {
			for y := 0; y < step.h; y++ {
				for x := 0; x < step.w; x++ {
					got, want := pix[(y*width+x)*4:(y*width+x)*4+3], step.img[(y*width+x)*4:(y*width+x)*4+3]

					for k := range got {
						off := int(got[k]) - int(want[k])
						if step.mode != "jpeg" && off != 0 || off > 12 || off < -12 {
							t.Fatalf("%s: pixel %d,%d is %v, want %v", step.name, x, y, got, want)
						}
					}
				}
			}
		})
	}

	if _, err := c.Receive(); !errors.Is(err, ErrProtocol) {
		t.Errorf("unknown Tight type: %v", err)
	}
}

func picture(width, height, colors int) []byte {
	rng := mrand.New(mrand.NewPCG(uint64(colors), 7))
	palette := make([][3]byte, colors)

	for i := range palette {
		palette[i] = [3]byte{byte(rng.Uint32()), byte(rng.Uint32()), byte(rng.Uint32())}
	}

	img := make([]byte, width*height*4)

	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			var p [3]byte

			switch {
			case colors == 0:
				p = [3]byte{byte(rng.Uint32()), byte(rng.Uint32()), byte(rng.Uint32())}
			case rng.IntN(4) == 0:
				p = palette[rng.IntN(colors)]
			default:
				p = palette[(x/37+y/23)%colors]
			}

			copy(img[(y*width+x)*4:], p[:])
		}
	}

	return img
}

func connect(t *testing.T, s *server, cfg *Config) (*Conn, error) {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	defer listener.Close()

	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	remote, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { remote.Close() })

	s.t, s.nc = t, remote

	ready := make(chan bool, 1)

	go func() {
		defer func() {
			if recover() != nil {
				ready <- false
			}
		}()

		ready <- s.handshake()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	c, err := NewConn(ctx, client, cfg)
	if err != nil {
		client.Close()
		<-ready

		return nil, err
	}

	if !<-ready {
		t.Fatal("the server did not finish the handshake")
	}

	t.Cleanup(func() { c.Close() })

	return c, nil
}

func same(t *testing.T, c *Conn, want []byte, what string) {
	t.Helper()

	c.Frame(func(pix []byte, width, height int) {
		for i := 0; i < len(want); i += 4 {
			if !bytes.Equal(pix[i:i+3], want[i:i+3]) {
				t.Fatalf("%s: pixel %d,%d is %v, want %v", what, i/4%width, i/4/width, pix[i:i+3], want[i:i+3])
			}
		}
	})
}

func TestHandshake(t *testing.T) {
	secret := func() (string, error) { return "sesame12", nil }
	cert, pool := certificate(t, "vnc.test")
	trusted := &tls.Config{ServerName: "vnc.test", RootCAs: pool}

	for _, tc := range []struct {
		name    string
		server  server
		cfg     Config
		failure error
	}{
		{"3.8 none", server{version: "RFB 003.008\n", types: []byte{secNone}}, Config{}, nil},
		{"3.7 none", server{version: "RFB 003.007\n", types: []byte{secNone}}, Config{}, nil},
		{"3.3 none", server{version: "RFB 003.003\n", types: []byte{secNone}}, Config{}, nil},
		{"3.3 password", server{version: "RFB 003.003\n", types: []byte{secVNC}, password: "sesame12"}, Config{Password: secret}, nil},
		{"3.8 password", server{version: "RFB 003.008\n", types: []byte{secVNC}, password: "sesame12"}, Config{Password: secret}, nil},
		{"wrong password", server{version: "RFB 003.008\n", types: []byte{secVNC}, password: "other"}, Config{Password: secret}, ErrAuth},
		{"no password given", server{version: "RFB 003.008\n", types: []byte{secVNC}, password: "x"}, Config{}, ErrAuth},
		{"apple", server{version: "RFB 003.889\n", types: []byte{secApple, 35}, user: "ana", password: "sesame12"}, Config{User: "ana", Password: secret}, nil},
		{"apple wrong user", server{version: "RFB 003.889\n", types: []byte{secApple}, user: "ana", password: "sesame12"}, Config{User: "bob", Password: secret}, ErrAuth},
		{"apple before password", server{version: "RFB 003.889\n", types: []byte{secVNC, secApple}, user: "ana", password: "sesame12"}, Config{User: "ana", Password: secret}, nil},
		{"unknown types", server{version: "RFB 003.008\n", types: []byte{21, 5}}, Config{}, ErrSecurity},
		{"tls password", server{version: "RFB 003.008\n", types: []byte{secVeNCrypt, secVNC}, subs: []uint32{258, subX509VNC}, password: "sesame12"}, Config{Password: secret, TLS: trusted}, nil},
		{"tls account", server{version: "RFB 003.008\n", types: []byte{secVeNCrypt}, subs: []uint32{subX509VNC, subX509Plain}, user: "ana", password: "sesame12"}, Config{User: "ana", Password: secret, TLS: trusted}, nil},
		{"tls wrong account", server{version: "RFB 003.008\n", types: []byte{secVeNCrypt}, subs: []uint32{subX509Plain}, user: "ana", password: "other"}, Config{User: "ana", Password: secret, TLS: trusted}, ErrAuth},
		{"tls no login", server{version: "RFB 003.008\n", types: []byte{secVeNCrypt}, subs: []uint32{subX509None}}, Config{TLS: trusted}, nil},
		{"tls unknown certificate", server{version: "RFB 003.008\n", types: []byte{secVeNCrypt}, subs: []uint32{subX509None}}, Config{TLS: &tls.Config{ServerName: "vnc.test"}}, ErrTLS},
		{"tls other name", server{version: "RFB 003.008\n", types: []byte{secVeNCrypt}, subs: []uint32{subX509None}}, Config{TLS: &tls.Config{ServerName: "other.test", RootCAs: trusted.RootCAs}}, ErrTLS},
		{"anonymous tls only", server{version: "RFB 003.008\n", types: []byte{secVeNCrypt}, subs: []uint32{257, 258, 259}}, Config{Password: secret}, ErrSecurity},
		{"plain login in the clear", server{version: "RFB 003.008\n", types: []byte{secVeNCrypt}, subs: []uint32{subPlain}, user: "ana", password: "sesame12"}, Config{User: "ana", Password: secret}, ErrSecurity},
		{"plain inside", server{version: "RFB 003.008\n", types: []byte{secVeNCrypt}, subs: []uint32{secVNC}, password: "sesame12"}, Config{Password: secret}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.server.width, tc.server.height = 40, 30
			tc.server.cert = cert

			c, err := connect(t, &tc.server, &tc.cfg)
			if !errors.Is(err, tc.failure) {
				t.Fatalf("error %v, want %v", err, tc.failure)
			}

			if err != nil {
				return
			}

			if w, h := c.Size(); w != 40 || h != 30 || c.Name() != "test" {
				t.Errorf("desktop %dx%d %q", w, h, c.Name())
			}

			if want := len(tc.server.subs) > 0 && tc.server.subs[0] != secVNC; c.Secure() != want {
				t.Errorf("secure %v, want %v", c.Secure(), want)
			}
		})
	}

	client, remote := net.Pipe()
	go remote.Write([]byte("HTTP/1.1 400\n"))

	if _, err := NewConn(context.Background(), client, nil); !errors.Is(err, ErrProtocol) {
		t.Errorf("not a VNC server: %v", err)
	}
}

func TestSlowPassword(t *testing.T) {
	s := &server{version: "RFB 003.008\n", types: []byte{secVNC}, password: "sesame12", width: 8, height: 8}
	client, remote := net.Pipe()
	s.t, s.nc = t, remote

	go func() {
		defer func() { recover() }()

		s.handshake()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	if _, err := NewConn(ctx, client, &Config{Password: func() (string, error) {
		time.Sleep(600 * time.Millisecond)

		return "sesame12", nil
	}}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a context that ended while the password was typed: %v", err)
	}
}

func TestEncodings(t *testing.T) {
	const width, height = 150, 100

	s := &server{version: "RFB 003.008\n", types: []byte{secNone}, width: width, height: height}

	c, err := connect(t, s, nil)
	if err != nil {
		t.Fatal(err)
	}

	noise := picture(width, height, 0)

	steps := []struct {
		name string
		img  []byte
		rect func(img []byte) []byte
	}{
		{"raw", noise, func(img []byte) []byte { return rawRect(img, width, 0, 0, width, height) }},
		{"hextile raw", picture(width, height, 0), func(img []byte) []byte { return hextileRect(img, width, 0, 0, width, height, 0) }},
		{"hextile rectangles", picture(width, height, 3), func(img []byte) []byte { return hextileRect(img, width, 0, 0, width, height, 1) }},
		{"rre", picture(width, height, 5), func(img []byte) []byte { return rreRect(img, width, 0, 0, width, height) }},
		{"zrle raw", picture(width, height, 0), func(img []byte) []byte { return s.zrleRect(img, width, 0, 0, width, height, 0) }},
		{"zrle solid", picture(width, height, 1), func(img []byte) []byte { return s.zrleRect(img, width, 0, 0, width, height, 1) }},
		{"zrle 2 colors", picture(width, height, 2), func(img []byte) []byte { return s.zrleRect(img, width, 0, 0, width, height, 1) }},
		{"zrle 4 colors", picture(width, height, 4), func(img []byte) []byte { return s.zrleRect(img, width, 0, 0, width, height, 1) }},
		{"zrle 16 colors", picture(width, height, 16), func(img []byte) []byte { return s.zrleRect(img, width, 0, 0, width, height, 1) }},
		{"zrle runs", picture(width, height, 9), func(img []byte) []byte { return s.zrleRect(img, width, 0, 0, width, height, 2) }},
		{"zrle palette runs", picture(width, height, 100), func(img []byte) []byte { return s.zrleRect(img, width, 0, 0, width, height, 3) }},
	}

	go func() {
		defer func() { recover() }()

		for _, step := range steps {
			s.update(step.rect(step.img))
		}

		s.update(rawRect(noise, width, 0, 0, width, height))

		copyRect := rectHead(20, 30, 100, 50, encCopyRect)
		s.update(append(copyRect, 0, 40, 0, 10), rectHead(0, 0, 0, 0, encLastRect))

		copyRect = rectHead(40, 10, 100, 50, encCopyRect)
		s.update(append(copyRect, 0, 20, 0, 30))

		cursor := append(rectHead(1, 2, 9, 2, encCursor), bytes.Repeat([]byte{1, 2, 3, 0}, 18)...)
		s.update(append(cursor, 0x80, 0x80, 0x00, 0x80), rectHead(0, 0, 60, 20, encDesktopSize))
		s.nc.Write([]byte{2})
		s.nc.Write(append([]byte{3, 0, 0, 0, 0, 0, 0, 3}, 'a', 0xE9, 'z'))
		s.nc.Write([]byte{1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		s.nc.Write(append(rectHead(0, 0, 0, 0, 0)[:0], 0, 0, 0, 1))
		s.nc.Write(rectHead(50, 0, 20, 20, encRaw))
	}()

	next := func() Event {
		t.Helper()

		ev, err := c.Receive()
		if err != nil {
			t.Fatal(err)
		}

		return ev
	}

	for _, step := range steps {
		ev, ok := next().(UpdateEvent)
		if !ok || len(ev.Rects) != 1 || ev.Rects[0] != image.Rect(0, 0, width, height) {
			t.Fatalf("%s: event %+v", step.name, ev)
		}

		same(t, c, step.img, step.name)
	}

	next()

	moved := bytes.Clone(noise)
	for j := 0; j < 50; j++ {
		copy(moved[((30+j)*width+20)*4:((30+j)*width+120)*4], noise[((10+j)*width+40)*4:((10+j)*width+140)*4])
	}

	if ev, ok := next().(UpdateEvent); !ok || len(ev.Rects) != 1 {
		t.Fatalf("copy with a last rectangle: %+v", ev)
	}

	same(t, c, moved, "copy up")

	again := bytes.Clone(moved)
	for j := 49; j >= 0; j-- {
		copy(again[((10+j)*width+40)*4:((10+j)*width+140)*4], moved[((30+j)*width+20)*4:((30+j)*width+120)*4])
	}

	next()
	same(t, c, again, "overlapping copy down")

	cursor, ok := next().(CursorEvent)
	if !ok || cursor.HotX != 1 || cursor.HotY != 2 || cursor.Width != 9 || cursor.Pix[3] != 255 || cursor.Pix[7] != 0 ||
		cursor.Pix[8*4+3] != 255 || cursor.Pix[9*4+3] != 0 || cursor.Pix[17*4+3] != 255 {
		t.Fatalf("cursor: %+v", cursor)
	}

	if ev, ok := next().(ResizeEvent); !ok || ev.Width != 60 || ev.Height != 20 {
		t.Fatalf("resize: %+v", ev)
	}

	if w, h := c.Size(); w != 60 || h != 20 {
		t.Errorf("size after the resize: %dx%d", w, h)
	}

	if _, ok := next().(BellEvent); !ok {
		t.Error("no bell")
	}

	if ev, ok := next().(ClipboardEvent); !ok || ev.Text != "aéz" {
		t.Errorf("clipboard: %+v", ev)
	}

	if _, err := c.Receive(); !errors.Is(err, ErrProtocol) {
		t.Errorf("rectangle outside the desktop: %v", err)
	}
}

func TestInput(t *testing.T) {
	s := &server{version: "RFB 003.008\n", types: []byte{secNone}, width: 8, height: 8}

	c, err := connect(t, s, nil)
	if err != nil {
		t.Fatal(err)
	}

	got := make(chan []byte, 1)

	go func() {
		defer func() { recover() }()

		got <- append(append(append(s.read(8), s.read(6)...), s.read(11)...), s.read(10)...)
	}()

	c.Key(0xFF0D, true)
	c.Pointer(300, -5, 5)
	c.SetClipboard("é€!")
	c.Refresh()

	want := []byte{4, 1, 0, 0, 0, 0, 0xFF, 0x0D, 5, 5, 1, 44, 0, 0, 6, 0, 0, 0, 0, 0, 0, 3, 0xE9, '?', '!', 3, 0, 0, 0, 0, 0, 0, 8, 0, 8}

	select {
	case b := <-got:
		if !bytes.Equal(b, want) {
			t.Errorf("sent %v, want %v", b, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the messages did not arrive")
	}
}

func TestDialFallback(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	defer listener.Close()

	kinds := make(chan byte, 2)

	go func() {
		for {
			nc, err := listener.Accept()
			if err != nil {
				return
			}

			go func() {
				defer nc.Close()
				defer func() { recover() }()

				s := &server{t: t, nc: nc, version: "RFB 003.008\n", password: "sesame12", width: 8, height: 8}
				nc.Write([]byte(s.version))
				s.read(12)
				nc.Write([]byte{2, secVeNCrypt, secVNC})

				kind := s.read(1)[0]
				kinds <- kind

				if kind == secVeNCrypt {
					nc.Write([]byte{0, 2})
					s.read(2)
					nc.Write([]byte{0, 1, 0, 0, 1, 2})
					s.read(4)

					return
				}

				if !s.challenge() {
					nc.Write([]byte{0, 0, 0, 1})

					return
				}

				nc.Write([]byte{0, 0, 0, 0})
				s.read(1)

				init := make([]byte, 24)
				binary.BigEndian.PutUint16(init, 8)
				binary.BigEndian.PutUint16(init[2:], 8)
				nc.Write(init)
				io.Copy(io.Discard, nc)
			}()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	c, err := Dial(ctx, listener.Addr().String(), &Config{Password: func() (string, error) { return "sesame12", nil }})
	if err != nil {
		t.Fatal(err)
	}

	defer c.Close()

	if first, second := <-kinds, <-kinds; first != secVeNCrypt || second != secVNC {
		t.Errorf("chose %d then %d", first, second)
	}

	if c.Secure() {
		t.Error("the plain login is reported as encrypted")
	}
}

func TestSetSize(t *testing.T) {
	s := &server{version: "RFB 003.008\n", types: []byte{secNone}, width: 40, height: 30}

	c, err := connect(t, s, nil)
	if err != nil {
		t.Fatal(err)
	}

	if err := c.SetSize(100, 80); !errors.Is(err, ErrResize) {
		t.Fatalf("before the server offered it: %v", err)
	}

	layout := func(reason, status, w, h int) []byte {
		rect := append(rectHead(reason, status, w, h, encExtSize), 1, 0, 0, 0)
		rect = append(rect, 0, 0, 0, 7, 0, 0, 0, 0)
		rect = binary.BigEndian.AppendUint16(rect, uint16(w))
		rect = binary.BigEndian.AppendUint16(rect, uint16(h))

		return append(rect, 0, 0, 0, 9)
	}

	asked := make(chan []byte, 1)
	offered := make(chan bool)

	go func() {
		defer func() { recover() }()

		s.update(layout(0, 0, 40, 30), rawRect(picture(40, 30, 0), 40, 0, 0, 2, 2))
		<-offered
		asked <- s.read(24)
		s.update(layout(1, 3, 5, 5))
		s.update(layout(1, 0, 100, 80))
		s.nc.Write([]byte{2})
	}()

	if _, ok := mustReceive(t, c).(UpdateEvent); !ok {
		t.Fatal("the first layout of the same size made an event")
	}

	if err := c.SetSize(0, 80); !errors.Is(err, ErrResize) {
		t.Errorf("empty size: %v", err)
	}

	if err := c.SetSize(100, 80); err != nil {
		t.Fatal(err)
	}

	close(offered)

	want := []byte{251, 0, 0, 100, 0, 80, 1, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 100, 0, 80, 0, 0, 0, 9}
	if got := <-asked; !bytes.Equal(got, want) {
		t.Errorf("request %v, want %v", got, want)
	}

	if ev, ok := mustReceive(t, c).(ResizeEvent); !ok || ev.Width != 100 || ev.Height != 80 {
		t.Fatalf("after the refusal and the change: %+v", ev)
	}

	if w, h := c.Size(); w != 100 || h != 80 {
		t.Errorf("size %dx%d", w, h)
	}

	if _, ok := mustReceive(t, c).(BellEvent); !ok {
		t.Error("no bell after the resize")
	}
}

func mustReceive(t *testing.T, c *Conn) Event {
	t.Helper()

	ev, err := c.Receive()
	if err != nil {
		t.Fatal(err)
	}

	return ev
}

func TestRichClipboard(t *testing.T) {
	s := &server{version: "RFB 003.008\n", types: []byte{secNone}, width: 8, height: 8}

	c, err := connect(t, s, nil)
	if err != nil {
		t.Fatal(err)
	}

	message := func(flags uint32, payload []byte) []byte {
		msg := []byte{3, 0, 0, 0}
		msg = binary.BigEndian.AppendUint32(msg, uint32(-int32(4+len(payload))))
		msg = binary.BigEndian.AppendUint32(msg, flags)

		return append(msg, payload...)
	}

	pack := func(text string) []byte {
		var out bytes.Buffer

		w := zlib.NewWriter(&out)
		w.Write(binary.BigEndian.AppendUint32(nil, uint32(len(text))))
		w.Write([]byte(text))
		w.Close()

		return out.Bytes()
	}

	receive := func() (uint32, []byte) {
		head := s.read(8)
		if head[0] != 6 {
			panic("not a clipboard message")
		}

		body := s.read(int(-int32(binary.BigEndian.Uint32(head[4:]))))

		return binary.BigEndian.Uint32(body), body[4:]
	}

	type sent struct {
		flags uint32
		body  []byte
	}

	if err := c.SetClipboard("café"); err != nil {
		t.Fatal(err)
	}

	if legacy := s.read(12); !bytes.Equal(legacy, []byte{6, 0, 0, 0, 0, 0, 0, 4, 'c', 'a', 'f', 0xE9}) {
		t.Fatalf("before the server offered it: %v", legacy)
	}

	got := make(chan sent, 8)
	set := make(chan bool)

	go func() {
		defer func() { recover() }()

		step := func(msg []byte) {
			s.nc.Write(msg)

			flags, body := receive()
			got <- sent{flags, body}
		}

		step(message(clipCaps|clipText|clipRequest|clipNotify|clipProvide, []byte{0, 16, 0, 0}))
		step(message(clipNotify|clipText, nil))
		s.nc.Write(message(clipNotify, nil))
		s.nc.Write(message(clipProvide|clipText, pack("héllo\r\nwörld\x00")))
		step(message(clipPeek, nil))
		<-set

		flags, body := receive()
		got <- sent{flags, body}

		step(message(clipRequest|clipText, nil))
		s.nc.Write(message(clipProvide|clipText, []byte("not zlib")))
	}()

	ev, ok := mustReceive(t, c).(ClipboardEvent)
	if !ok || ev.Text != "héllo\nwörld" {
		t.Fatalf("text from the server: %+v", ev)
	}

	done := make(chan error, 1)

	go func() {
		_, err := c.Receive()
		done <- err
	}()

	if caps := <-got; caps.flags != clipCaps|clipText|clipRequest|clipPeek|clipNotify|clipProvide || len(caps.body) != 4 {
		t.Errorf("capabilities %x %v", caps.flags, caps.body)
	}

	if request := <-got; request.flags != clipRequest|clipText {
		t.Errorf("request %x", request.flags)
	}

	if peeked := <-got; peeked.flags != clipNotify|clipText {
		t.Errorf("answer to the peek %x", peeked.flags)
	}

	if err := c.SetClipboard("čao\nx"); err != nil {
		t.Fatal(err)
	}

	close(set)

	if notify := <-got; notify.flags != clipNotify|clipText {
		t.Errorf("notify %x", notify.flags)
	}

	provided := <-got
	if provided.flags != clipProvide|clipText {
		t.Fatalf("provide %x", provided.flags)
	}

	z, err := zlib.NewReader(bytes.NewReader(provided.body))
	if err != nil {
		t.Fatal(err)
	}

	plain, _ := io.ReadAll(z)
	if want := "čao\r\nx\x00"; len(plain) < 4 || string(plain[4:]) != want || binary.BigEndian.Uint32(plain) != uint32(len(want)) {
		t.Errorf("provided %q", plain)
	}

	if err := <-done; !errors.Is(err, ErrProtocol) {
		t.Errorf("a broken provide: %v", err)
	}
}

type replay struct {
	r *bytes.Reader
}

func (p *replay) Read(b []byte) (int, error)       { return p.r.Read(b) }
func (p *replay) Write(b []byte) (int, error)      { return len(b), nil }
func (p *replay) Close() error                     { return nil }
func (p *replay) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (p *replay) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (p *replay) SetDeadline(time.Time) error      { return nil }
func (p *replay) SetReadDeadline(time.Time) error  { return nil }
func (p *replay) SetWriteDeadline(time.Time) error { return nil }

func message(rects ...[]byte) []byte {
	msg := []byte{0, 0, 0, byte(len(rects))}

	for _, r := range rects {
		msg = append(msg, r...)
	}

	return msg
}

func FuzzReceive(f *testing.F) {
	const width, height = 16, 12

	img := picture(width, height, 6)
	fresh := func() *server { return &server{width: width, height: height} }

	f.Add(message(rawRect(img, width, 0, 0, width, height)))
	f.Add(message(append(rectHead(2, 2, 4, 4, encCopyRect), 0, 0, 0, 0)))
	f.Add(message(rreRect(img, width, 0, 0, width, height)))
	f.Add(message(hextileRect(img, width, 0, 0, width, height, 0), hextileRect(img, width, 0, 0, width, height, 1)))

	for mode := 0; mode < 4; mode++ {
		f.Add(message(fresh().zrleRect(picture(width, height, []int{0, 1, 4, 100}[mode]), width, 0, 0, width, height, mode)))
	}

	for _, mode := range []string{"fill", "copy", "palette", "gradient", "jpeg"} {
		f.Add(message(fresh().tightRect(img, width, 0, 0, width, height, mode, 1, true)))
	}

	f.Add(message(append(rectHead(1, 1, 2, 2, encCursor), append(bytes.Repeat([]byte{1, 2, 3, 0}, 4), 0xC0, 0x40)...),
		rectHead(0, 0, 20, 10, encDesktopSize), rectHead(0, 0, 0, 0, encLastRect)))
	f.Add(message(append(rectHead(0, 0, 24, 16, encExtSize), 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 24, 0, 16, 0, 0, 0, 0)))
	f.Add([]byte{2, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	f.Add(append([]byte{3, 0, 0, 0, 0, 0, 0, 3}, 'a', 0xE9, 'z'))

	var packed bytes.Buffer

	w := zlib.NewWriter(&packed)
	w.Write([]byte{0, 0, 0, 3, 'h', 'i', 0})
	w.Close()

	rich := []byte{3, 0, 0, 0}
	rich = binary.BigEndian.AppendUint32(rich, uint32(-int32(4+packed.Len())))
	rich = binary.BigEndian.AppendUint32(rich, clipProvide|clipText)
	f.Add(append(append([]byte{3, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xF8, 1, 0, 0, 1, 0, 0, 0, 0}, rich...), packed.Bytes()...))

	f.Fuzz(func(t *testing.T, data []byte) {
		p := &replay{r: bytes.NewReader(data)}
		c := &Conn{nc: p, r: bufio.NewReaderSize(p, 64<<10)}

		if err := c.resize(width, height); err != nil {
			t.Fatal(err)
		}

		for range 64 {
			if _, err := c.Receive(); err != nil {
				return
			}
		}
	})
}

func FuzzHandshake(f *testing.F) {
	init := make([]byte, 24)
	binary.BigEndian.PutUint16(init, 8)
	binary.BigEndian.PutUint16(init[2:], 8)
	init = append(init[:20], 0, 0, 0, 4, 't', 'e', 's', 't')

	f.Add(append([]byte("RFB 003.008\n\x01\x01\x00\x00\x00\x00"), init...))
	f.Add(append([]byte("RFB 003.003\n\x00\x00\x00\x01"), init...))
	f.Add(append(append([]byte("RFB 003.008\n\x01\x02"), make([]byte, 16)...), append([]byte{0, 0, 0, 0}, init...)...))
	f.Add([]byte("RFB 003.008\n\x01\x13\x00\x02\x00\x01\x00\x00\x01\x05\x01"))
	f.Add([]byte("RFB 003.008\n\x01\x13\x00\x02\x00\x01\x00\x00\x00\x02"))
	f.Add(append([]byte("RFB 003.889\n\x01\x1e\x00\x02\x00\x40"), make([]byte, 128)...))
	f.Add([]byte("RFB 003.008\n\x00\x00\x00\x00\x05wrong"))

	f.Fuzz(func(t *testing.T, data []byte) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()

		cfg := &Config{User: "ana", Password: func() (string, error) { return "sesame12", nil }, TLS: &tls.Config{InsecureSkipVerify: true}}

		if c, err := NewConn(ctx, &replay{r: bytes.NewReader(data)}, cfg); err == nil {
			c.Receive()
		}
	})
}

func zrleData(rect []byte, flush bool, tiles ...[]byte) []byte {
	var packed bytes.Buffer

	w := zlib.NewWriter(&packed)
	for _, tile := range tiles {
		w.Write(tile)
	}

	if flush {
		w.Flush()
	} else {
		w.Close()
	}

	return append(binary.BigEndian.AppendUint32(rect, uint32(packed.Len())), packed.Bytes()...)
}

func TestBadServer(t *testing.T) {
	const width, height = 16, 12

	jpeg := (&server{width: width, height: height}).tightRect(picture(width, height, 0), width, 0, 0, width, height, "jpeg", 0, false)
	binary.BigEndian.PutUint16(jpeg[4:], 8)
	binary.BigEndian.PutUint16(jpeg[6:], 6)

	junk := zrleData(rectHead(0, 0, 1, 1, encZRLE), true, []byte{1, 9, 9, 9})
	junk = append(junk, bytes.Repeat([]byte{0x5A}, 2*inflateSlack)...)
	binary.BigEndian.PutUint32(junk[12:], uint32(len(junk)-16))

	solid := []byte{1, 9, 9, 9}

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"JPEG larger than its rectangle", message(jpeg)},
		{"desktop of 65535x65535", message(rectHead(0, 0, 65535, 65535, encDesktopSize))},
		{"extended desktop of 65535x65535", message(append(rectHead(0, 0, 65535, 65535, encExtSize), 0, 0, 0, 0))},
		{"compressed data nobody reads", message(junk)},
		{"ZRLE after the end of its stream", message(zrleData(rectHead(0, 0, 1, 1, encZRLE), false, solid), zrleData(rectHead(0, 0, 1, 1, encZRLE), false, solid))},
		{"ZRLE run longer than its tile", message(zrleData(rectHead(0, 0, 2, 2, encZRLE), true, append([]byte{128, 1, 2, 3}, bytes.Repeat([]byte{0xFF}, 1<<16)...)))},
		{"broken zlib header", message(append(binary.BigEndian.AppendUint32(rectHead(0, 0, 1, 1, encZRLE), 4), 0xFF, 0xFF, 0xFF, 0xFF))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &replay{r: bytes.NewReader(tc.data)}
			c := &Conn{nc: p, r: bufio.NewReaderSize(p, 64<<10)}

			if err := c.resize(width, height); err != nil {
				t.Fatal(err)
			}

			var err error

			for range 8 {
				if _, err = c.Receive(); err != nil {
					break
				}
			}

			if !errors.Is(err, ErrProtocol) {
				t.Errorf("error %v, want ErrProtocol", err)
			}
		})
	}
}

func TestFrameDuringUpdate(t *testing.T) {
	const width, height = 64, 64

	s := &server{version: "RFB 003.008\n", types: []byte{secNone}, width: width, height: height}

	c, err := connect(t, s, nil)
	if err != nil {
		t.Fatal(err)
	}

	img := picture(width, height, 0)
	rect := rawRect(img, width, 0, 0, width, height)
	half := 4 + 12 + len(rect[12:])/2
	msg := message(rect)
	more := make(chan bool)

	go func() {
		defer func() { recover() }()

		s.nc.Write(msg[:half])
		<-more
		s.nc.Write(msg[half:])
	}()

	got := make(chan Event, 1)

	go func() {
		ev, _ := c.Receive()
		got <- ev
	}()

	time.Sleep(50 * time.Millisecond)

	framed := make(chan bool)

	go func() {
		c.Frame(func([]byte, int, int) {})
		close(framed)
	}()

	select {
	case <-framed:
	case <-time.After(2 * time.Second):
		t.Fatal("Frame waited for the network")
	}

	close(more)

	if _, ok := (<-got).(UpdateEvent); !ok {
		t.Fatal("no update")
	}

	same(t, c, img, "raw after a pause")
}

func TestJPEGHeaderSize(t *testing.T) {
	const width, height = 16, 12

	rect := (&server{width: width, height: height}).tightRect(picture(width, height, 0), width, 0, 0, width, height, "jpeg", 0, false)

	sof := bytes.Index(rect, []byte{0xFF, 0xD8}) + 2
	for rect[sof+1] != 0xC0 {
		sof += 2 + int(binary.BigEndian.Uint16(rect[sof+2:]))
	}

	binary.BigEndian.PutUint16(rect[sof+5:], 8000)
	binary.BigEndian.PutUint16(rect[sof+7:], 8000)

	p := &replay{r: bytes.NewReader(message(rect))}
	c := &Conn{nc: p, r: bufio.NewReaderSize(p, 64<<10)}

	if err := c.resize(width, height); err != nil {
		t.Fatal(err)
	}

	var before, after runtime.MemStats

	runtime.ReadMemStats(&before)
	_, err := c.Receive()
	runtime.ReadMemStats(&after)

	if !errors.Is(err, ErrProtocol) {
		t.Errorf("error %v, want ErrProtocol", err)
	}

	if grown := after.TotalAlloc - before.TotalAlloc; grown > 16<<20 {
		t.Errorf("a JPEG header of 8000x8000 made the client allocate %d MB", grown>>20)
	}
}
