package rfb

import (
	"crypto/aes"
	"crypto/des"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math/big"
	"math/bits"
	"slices"
)

const (
	secNone  = 1
	secVNC   = 2
	secApple = 30
)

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
	order := []byte{secNone, secVNC, secApple}

	if cfg.User != "" {
		order = []byte{secNone, secApple, secVNC}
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
