// rfb-probe connects to a VNC server, reports what it receives and saves the desktop as a PNG.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"flag"
	"fmt"
	"image"
	"image/png"
	"os"
	"time"

	"github.com/gen2brain/rfb"
)

func main() {
	addr := flag.String("addr", "", "host:port, for example 10.0.0.5:5900")
	user := flag.String("user", "", "user name, for servers that log in accounts")
	pass := flag.String("pass", "", "password")
	shot := flag.String("screenshot", "", "save the desktop to this PNG")
	wait := flag.Duration("wait", 5*time.Second, "how long to receive updates")
	copied := flag.String("copy", "", "text to put on the remote clipboard one second after connecting")
	insecure := flag.Bool("insecure", false, "accept any certificate of an encrypted login and print its fingerprint")
	flag.Parse()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	began := time.Now()

	cfg := &rfb.Config{User: *user, Password: func() (string, error) { return *pass, nil }}

	if *insecure {
		cfg.TLS = &tls.Config{InsecureSkipVerify: true, VerifyConnection: func(state tls.ConnectionState) error {
			for _, cert := range state.PeerCertificates {
				fmt.Printf("certificate %s, SHA-256 %x\n", cert.Subject, sha256.Sum256(cert.Raw))
			}

			return nil
		}}
	}

	c, err := rfb.Dial(ctx, *addr, cfg)
	if err != nil {
		fmt.Println("failed:", err)
		os.Exit(1)
	}

	defer c.Close()

	w, h := c.Size()
	fmt.Printf("connected in %v: %q, %dx%d\n", time.Since(began).Round(time.Millisecond), c.Name(), w, h)

	time.AfterFunc(*wait, func() { c.Close() })

	if *copied != "" {
		time.AfterFunc(time.Second, func() { c.SetClipboard(*copied) })
	}

	updates, rects, pixels := 0, 0, 0

	for {
		ev, err := c.Receive()
		if err != nil {
			break
		}

		switch ev := ev.(type) {
		case rfb.UpdateEvent:
			updates++
			rects += len(ev.Rects)

			for _, r := range ev.Rects {
				pixels += r.Dx() * r.Dy()
			}
		case rfb.ResizeEvent:
			fmt.Printf("resize: %dx%d\n", ev.Width, ev.Height)
		case rfb.CursorEvent:
			fmt.Printf("cursor: %dx%d hot=(%d,%d)\n", ev.Width, ev.Height, ev.HotX, ev.HotY)
		case rfb.BellEvent:
			fmt.Println("bell")
		case rfb.ClipboardEvent:
			fmt.Printf("clipboard: %q\n", ev.Text)
		}
	}

	fmt.Printf("updates: %d, rectangles: %d, pixels: %d\n", updates, rects, pixels)

	if *shot == "" {
		return
	}

	c.Frame(func(pix []byte, width, height int) {
		img := image.NewRGBA(image.Rect(0, 0, width, height))
		for i := 0; i < len(pix); i += 4 {
			img.Pix[i], img.Pix[i+1], img.Pix[i+2], img.Pix[i+3] = pix[i+2], pix[i+1], pix[i], 255
		}

		f, err := os.Create(*shot)
		if err != nil {
			fmt.Println(err)

			return
		}

		defer f.Close()

		if err := png.Encode(f, img); err == nil {
			fmt.Println("saved screenshot:", *shot)
		}
	})
}
