package rfb

import (
	"bufio"
	"crypto/aes"
	"crypto/des"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"math/big"
	"math/bits"
	"slices"
)

const (
	secNone     = 1
	secVNC      = 2
	secVeNCrypt = 19
	secApple    = 30
)

const (
	subPlain     = 256
	subX509None  = 260
	subX509VNC   = 261
	subX509Plain = 262
)

var errSubtype = fmt.Errorf("%w: no usable encrypted login", ErrSecurity)

func (c *Conn) security(cfg *Config) (byte, error) {
	if c.version == 3 {
		b, err := c.read(4)
		if err != nil {
			return 0, err
		}

		kind := binary.BigEndian.Uint32(b)
		if kind == 0 {
			return 0, fmt.Errorf("%w: %s", ErrSecurity, c.reason())
		}

		if kind != secNone && kind != secVNC {
			return 0, fmt.Errorf("%w: the server wants type %d", ErrSecurity, kind)
		}

		return byte(kind), nil
	}

	b, err := c.read(1)
	if err != nil {
		return 0, err
	}

	if b[0] == 0 {
		return 0, fmt.Errorf("%w: %s", ErrSecurity, c.reason())
	}

	if b, err = c.read(int(b[0])); err != nil {
		return 0, err
	}

	offered := slices.Clone(b)
	order := []byte{secVeNCrypt, secNone, secVNC, secApple}

	if cfg.User != "" {
		order = []byte{secVeNCrypt, secNone, secApple, secVNC}
	}

	if c.plain {
		order = order[1:]
	}

	for _, kind := range order {
		if slices.Contains(offered, kind) {
			return kind, c.send([]byte{kind})
		}
	}

	return 0, fmt.Errorf("%w: the server offers %v", ErrSecurity, offered)
}

func (c *Conn) password(cfg *Config) (string, error) {
	if cfg.Password == nil {
		return "", fmt.Errorf("%w: the server asks for a password", ErrAuth)
	}

	secret, err := cfg.Password()
	c.rearm()

	return secret, err
}

func (c *Conn) authenticate(kind byte, cfg *Config) error {
	switch kind {
	case secVNC:
		return c.authVNC(cfg)
	case secApple:
		return c.authApple(cfg)
	case secVeNCrypt:
		return c.authVeNCrypt(cfg)
	}

	return nil
}

func (c *Conn) authVeNCrypt(cfg *Config) error {
	b, err := c.read(2)
	if err != nil {
		return err
	}

	if b[0] != 0 || b[1] < 2 {
		return fmt.Errorf("%w: VeNCrypt version %d.%d", ErrSecurity, b[0], b[1])
	}

	if err := c.send([]byte{0, 2}); err != nil {
		return err
	}

	if b, err = c.read(1); err != nil {
		return err
	}

	if b[0] != 0 {
		return fmt.Errorf("%w: the server refused VeNCrypt 0.2", ErrSecurity)
	}

	if b, err = c.read(1); err != nil {
		return err
	}

	if b, err = c.read(4 * int(b[0])); err != nil {
		return err
	}

	var offered []uint32
	for i := 0; i+4 <= len(b); i += 4 {
		offered = append(offered, binary.BigEndian.Uint32(b[i:]))
	}

	order := []uint32{subX509VNC, subX509None, subX509Plain, secNone, secVNC, subPlain}
	if cfg.User != "" {
		order = []uint32{subX509Plain, subX509VNC, subX509None, secNone, secVNC, subPlain}
	}

	kind := uint32(0)

	for _, want := range order {
		if slices.Contains(offered, want) {
			kind = want

			break
		}
	}

	if kind == 0 {
		return fmt.Errorf("%w (the server offers %v)", errSubtype, offered)
	}

	if err := c.send(binary.BigEndian.AppendUint32(nil, kind)); err != nil {
		return err
	}

	if kind >= subX509None {
		if b, err = c.read(1); err != nil {
			return err
		}

		if b[0] != 1 {
			return fmt.Errorf("%w: the server refused the encrypted login", ErrSecurity)
		}

		if c.r.Buffered() != 0 {
			return fmt.Errorf("%w: data before the TLS handshake", ErrProtocol)
		}

		conf := &tls.Config{}
		if cfg.TLS != nil {
			conf = cfg.TLS.Clone()
		}

		if conf.ServerName == "" {
			conf.ServerName = c.host
		}

		secure := tls.Client(c.nc, conf)
		if err := secure.Handshake(); err != nil {
			return fmt.Errorf("%w: %w", ErrTLS, err)
		}

		c.rearm()

		c.nc = secure
		c.r = bufio.NewReaderSize(secure, 64<<10)
		c.secure = true
	}

	switch kind {
	case secVNC, subX509VNC:
		return c.authVNC(cfg)
	case subPlain, subX509Plain:
		secret, err := c.password(cfg)
		if err != nil {
			return err
		}

		out := binary.BigEndian.AppendUint32(nil, uint32(len(cfg.User)))
		out = binary.BigEndian.AppendUint32(out, uint32(len(secret)))

		return c.send(append(append(out, cfg.User...), secret...))
	}

	return nil
}

func (c *Conn) authVNC(cfg *Config) error {
	b, err := c.read(16)
	if err != nil {
		return err
	}

	challenge := slices.Clone(b)

	secret, err := c.password(cfg)
	if err != nil {
		return err
	}

	var key [8]byte
	for i := 0; i < len(key) && i < len(secret); i++ {
		key[i] = bits.Reverse8(secret[i])
	}

	block, err := des.NewCipher(key[:])
	if err != nil {
		return err
	}

	block.Encrypt(challenge[:8], challenge[:8])
	block.Encrypt(challenge[8:], challenge[8:])

	return c.send(challenge)
}

func (c *Conn) authApple(cfg *Config) error {
	b, err := c.read(4)
	if err != nil {
		return err
	}

	generator := new(big.Int).SetBytes(b[:2])
	size := int(binary.BigEndian.Uint16(b[2:]))

	if size < 64 || size > 1024 {
		return fmt.Errorf("%w: key of %d bytes", ErrProtocol, size)
	}

	if b, err = c.read(2 * size); err != nil {
		return err
	}

	prime := new(big.Int).SetBytes(b[:size])
	peer := new(big.Int).SetBytes(b[size:])

	if prime.Sign() == 0 {
		return fmt.Errorf("%w: empty prime", ErrProtocol)
	}

	secret, err := c.password(cfg)
	if err != nil {
		return err
	}

	private, err := rand.Int(rand.Reader, prime)
	if err != nil {
		return err
	}

	public := new(big.Int).Exp(generator, private, prime).FillBytes(make([]byte, size))
	shared := new(big.Int).Exp(peer, private, prime).FillBytes(make([]byte, size))
	key := md5.Sum(shared)

	plain := make([]byte, 128)
	rand.Read(plain)

	if len(cfg.User) > 63 || len(secret) > 63 {
		return fmt.Errorf("%w: user name or password longer than 63 bytes", ErrAuth)
	}

	copy(plain, append([]byte(cfg.User), 0))
	copy(plain[64:], append([]byte(secret), 0))

	block, err := aes.NewCipher(key[:])
	if err != nil {
		return err
	}

	out := make([]byte, 128, 128+size)
	for i := 0; i < 128; i += 16 {
		block.Encrypt(out[i:], plain[i:])
	}

	return c.send(append(out, public...))
}
