//go:build windows || linux

package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"runtime"
)

var (
	trayIconProtected []byte
	trayIconWarning   []byte
	trayIconDanger    []byte
)

func initTrayIcons() {
	if trayIconProtected != nil {
		return
	}
	trayIconProtected = generateShieldIcon(color.NRGBA{R: 16, G: 185, B: 129, A: 255}, color.NRGBA{R: 2, G: 6, B: 23, A: 255})
	trayIconWarning = generateShieldIcon(color.NRGBA{R: 245, G: 158, B: 11, A: 255}, color.NRGBA{R: 2, G: 6, B: 23, A: 255})
	trayIconDanger = generateShieldIcon(color.NRGBA{R: 239, G: 68, B: 68, A: 255}, color.NRGBA{R: 255, G: 255, B: 255, A: 255})
}

func loadCustomTrayIcon() []byte {
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	exts := []string{".png", ".ico", ".jpg"}
	if runtime.GOOS == "windows" {
		exts = []string{".ico", ".png", ".jpg"}
	}
	for _, ext := range exts {
		if data, err := os.ReadFile(filepath.Join(filepath.Dir(exe), "cybersec"+ext)); err == nil && len(data) > 0 {
			return data
		}
	}
	return nil
}

// generateShieldIcon renders a crisp 32x32 shield icon as ICO on Windows
// (PNG-in-ICO container supported natively by Windows Vista+) and PNG on Linux.
func generateShieldIcon(fill, glyph color.NRGBA) []byte {
	const size = 32
	img := image.NewNRGBA(image.Rect(0, 0, size, size))

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if insideShield(x, y, size) {
				if isShieldBorder(x, y, size) {
					img.SetNRGBA(x, y, lighten(fill, 45))
				} else {
					img.SetNRGBA(x, y, fill)
				}
			}
		}
	}

	// Draw a clean checkmark glyph in the center of the shield.
	drawLine(img, 10, 16, 14, 21, glyph, 2)
	drawLine(img, 14, 21, 22, 11, glyph, 2)

	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, img); err != nil {
		return nil
	}
	if runtime.GOOS != "windows" {
		return pngBuf.Bytes()
	}
	return wrapPNGInICO(pngBuf.Bytes(), size, size)
}

func insideShield(x, y, size int) bool {
	if y < 3 || y > size-3 {
		return false
	}
	ny := float64(y-3) / float64(size-6) // 0..1
	nx := (float64(x) + 0.5 - float64(size)/2.0) / (float64(size)/2.0 - 3.0)
	if nx < 0 {
		nx = -nx
	}
	var halfWidth float64
	switch {
	case ny < 0.14:
		// Slight crown at top center
		halfWidth = 1.0 - (0.14-ny)*0.8
	case ny < 0.52:
		halfWidth = 1.0
	default:
		t := (ny - 0.52) / 0.48
		halfWidth = 1.0 - t*t
	}
	return nx <= halfWidth
}

func isShieldBorder(x, y, size int) bool {
	return !insideShield(x-1, y, size) || !insideShield(x+1, y, size) ||
		!insideShield(x, y-1, size) || !insideShield(x, y+1, size)
}

func lighten(c color.NRGBA, delta uint8) color.NRGBA {
	add := func(v, d uint8) uint8 {
		if int(v)+int(d) > 255 {
			return 255
		}
		return v + d
	}
	return color.NRGBA{R: add(c.R, delta), G: add(c.G, delta), B: add(c.B, delta), A: c.A}
}

func drawLine(img *image.NRGBA, x0, y0, x1, y1 int, col color.NRGBA, radius int) {
	dx := x1 - x0
	dy := y1 - y0
	steps := absInt(dx)
	if absInt(dy) > steps {
		steps = absInt(dy)
	}
	if steps == 0 {
		return
	}
	for i := 0; i <= steps; i++ {
		fx := float64(x0) + float64(dx)*float64(i)/float64(steps)
		fy := float64(y0) + float64(dy)*float64(i)/float64(steps)
		cx, cy := int(fx+0.5), int(fy+0.5)
		for oy := -radius / 2; oy <= radius/2; oy++ {
			for ox := -radius / 2; ox <= radius/2; ox++ {
				px, py := cx+ox, cy+oy
				if px >= 0 && py >= 0 && px < img.Bounds().Dx() && py < img.Bounds().Dy() {
					img.SetNRGBA(px, py, col)
				}
			}
		}
	}
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func wrapPNGInICO(pngData []byte, width, height byte) []byte {
	var buf bytes.Buffer
	// ICONDIR (6 bytes)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0)) // reserved
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1)) // type: icon
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1)) // image count
	// ICONDIRENTRY (16 bytes)
	buf.WriteByte(width)
	buf.WriteByte(height)
	buf.WriteByte(0)                                                  // palette
	buf.WriteByte(0)                                                  // reserved
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))            // color planes
	_ = binary.Write(&buf, binary.LittleEndian, uint16(32))           // bits per pixel
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(pngData))) // image size
	_ = binary.Write(&buf, binary.LittleEndian, uint32(6+16))         // image offset
	buf.Write(pngData)
	return buf.Bytes()
}
