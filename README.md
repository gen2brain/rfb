## rfb
[![Status](https://github.com/gen2brain/rfb/actions/workflows/test.yml/badge.svg)](https://github.com/gen2brain/rfb/actions)
[![Go Reference](https://pkg.go.dev/badge/github.com/gen2brain/rfb.svg)](https://pkg.go.dev/github.com/gen2brain/rfb)

`rfb` is a VNC client library for the RFB protocol, in pure Go. It keeps the remote desktop in its own buffer and
reports what changed; drawing it is up to the caller. No CGo, no dependencies.

### Usage

```go
c, err := rfb.Dial(ctx, "10.0.0.5:5900", &rfb.Config{
	Password: func() (string, error) { return "secret", nil },
})
if err != nil {
	return err
}
defer c.Close()

for {
	ev, err := c.Receive()
	if err != nil {
		return err
	}

	switch ev := ev.(type) {
	case rfb.UpdateEvent:
		c.Frame(func(pix []byte, width, height int) {
			paint(pix, width, height, ev.Rects) // 4 bytes per pixel: B, G, R, unused
		})
	case rfb.ResizeEvent:
		resize(ev.Width, ev.Height)
	}
}
```

Input goes back with `Key`, `Pointer` and `SetClipboard`; `SetSize` asks the server to resize its desktop.
`Config.JPEG` replaces image/jpeg for the JPEG pictures of the Tight encoding.

### Supported

- Logins: none, VNC password, macOS accounts (Apple Remote Desktop), and VeNCrypt with certificates
  (X509None, X509Vnc, X509Plain). `Config.TLS` decides which certificates are trusted.
- Encodings: Raw, CopyRect, RRE, Hextile, ZRLE and Tight with JPEG.
- Cursor shapes, desktop resize in both directions, clipboard text in Latin-1 and, with servers that have the
  extended clipboard, in UTF-8.
- Tested with macOS Screen Sharing and TigerVNC.

VeNCrypt without certificates (anonymous TLS) is not supported; `Dial` then uses another login the server offers.

### License

MIT
