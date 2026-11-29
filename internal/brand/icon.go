// Package brand draws the PerfectImage icon: a deep-blue rounded tile with
// three stacked white layers (a stack of VM images). It is drawn in code so
// the Windows executable icon, the tray icon and the favicon stay identical
// at every size. The tray variants add a status dot.
package brand

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"math"
)

// Status is the tray status dot.
type Status int

// Status dots.
const (
	StatusNone    Status = iota // the plain icon
	StatusOK                    // green: running and answering
	StatusWarn                  // amber: starting, or running but not answering
	StatusStopped               // red: stopped or not installed
)

var (
	bgTop    = color.NRGBA{0x25, 0x63, 0xeb, 0xff} // blue-600
	bgBottom = color.NRGBA{0x1e, 0x3a, 0x8a, 0xff} // blue-900
	dotColor = map[Status]color.NRGBA{
		StatusOK:      {0x22, 0xc5, 0x5e, 0xff},
		StatusWarn:    {0xf5, 0x9e, 0x0b, 0xff},
		StatusStopped: {0xef, 0x44, 0x44, 0xff},
	}
)

// IconSizes are the sizes in the .ico file.
var IconSizes = []int{16, 20, 24, 32, 40, 48, 64, 128, 256}

// Image draws the icon at size×size pixels.
func Image(size int, st Status) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	const ss = 4 // supersampling per axis
	s := float64(size)
	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var r, g, b, a float64
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					// Normalised coordinates in [0,1].
					x := (float64(px) + (float64(sx)+0.5)/ss) / s
					y := (float64(py) + (float64(sy)+0.5)/ss) / s
					c, ok := sample(x, y, st)
					if !ok {
						continue
					}
					af := float64(c.A) / 255
					r += float64(c.R) * af
					g += float64(c.G) * af
					b += float64(c.B) * af
					a += af
				}
			}
			n := float64(ss * ss)
			if a == 0 {
				continue
			}
			img.SetNRGBA(px, py, color.NRGBA{
				R: uint8(math.Round(r / a)), G: uint8(math.Round(g / a)), B: uint8(math.Round(b / a)),
				A: uint8(math.Round(a / n * 255)),
			})
		}
	}
	return img
}

// sample returns the colour at a normalised point, back to front.
func sample(x, y float64, st Status) (color.NRGBA, bool) {
	if !inRoundRect(x, y, 0.03, 0.03, 0.97, 0.97, 0.22) {
		return color.NRGBA{}, false
	}
	c := lerp(bgTop, bgBottom, y)
	// Three layers, bottom first; the upper ones cover the lower ones.
	layers := []struct {
		cy    float64
		alpha float64
	}{{0.68, 0.55}, {0.55, 0.78}, {0.40, 1}}
	for i, l := range layers {
		top := i == len(layers)-1
		// A thin gap in the background colour separates the layers.
		if !top && inDiamond(x, y, 0.5, layers[i+1].cy, 0.36, 0.17, 0.035) {
			continue
		}
		if inDiamond(x, y, 0.5, l.cy, 0.34, 0.16, 0) {
			c = over(c, color.NRGBA{0xff, 0xff, 0xff, uint8(255 * l.alpha)})
		}
	}
	if dc, ok := dotColor[st]; ok {
		const cx, cy, r = 0.76, 0.76, 0.21
		d := math.Hypot(x-cx, y-cy)
		switch {
		case d <= r-0.05:
			return dc, true
		case d <= r:
			return color.NRGBA{0xff, 0xff, 0xff, 0xff}, true // white ring
		}
	}
	return c, true
}

func inRoundRect(x, y, x0, y0, x1, y1, rad float64) bool {
	if x < x0 || x > x1 || y < y0 || y > y1 {
		return false
	}
	cx := math.Min(math.Max(x, x0+rad), x1-rad)
	cy := math.Min(math.Max(y, y0+rad), y1-rad)
	return math.Hypot(x-cx, y-cy) <= rad
}

// inDiamond reports whether (x,y) lies in the rhombus centred at (cx,cy) with
// half-width hw and half-height hh, grown by pad.
func inDiamond(x, y, cx, cy, hw, hh, pad float64) bool {
	return math.Abs(x-cx)/(hw+pad)+math.Abs(y-cy)/(hh+pad) <= 1
}

func lerp(a, b color.NRGBA, t float64) color.NRGBA {
	f := func(p, q uint8) uint8 { return uint8(math.Round(float64(p) + (float64(q)-float64(p))*t)) }
	return color.NRGBA{f(a.R, b.R), f(a.G, b.G), f(a.B, b.B), 0xff}
}

func over(dst, src color.NRGBA) color.NRGBA {
	a := float64(src.A) / 255
	f := func(d, s uint8) uint8 { return uint8(math.Round(float64(s)*a + float64(d)*(1-a))) }
	return color.NRGBA{f(dst.R, src.R), f(dst.G, src.G), f(dst.B, src.B), 0xff}
}

// PNG returns the icon as a PNG.
func PNG(size int, st Status) []byte {
	var b bytes.Buffer
	_ = png.Encode(&b, Image(size, st))
	return b.Bytes()
}

// ICO returns a Windows .ico holding the given sizes as PNG images (Vista+).
func ICO(st Status, sizes ...int) []byte {
	if len(sizes) == 0 {
		sizes = IconSizes
	}
	pngs := make([][]byte, len(sizes))
	for i, s := range sizes {
		pngs[i] = PNG(s, st)
	}
	var b bytes.Buffer
	le := binary.LittleEndian
	_ = binary.Write(&b, le, [3]uint16{0, 1, uint16(len(sizes))}) // reserved, type icon, count
	offset := 6 + 16*len(sizes)
	for i, s := range sizes {
		dim := uint8(s)
		if s >= 256 {
			dim = 0 // 0 means 256
		}
		b.Write([]byte{dim, dim, 0, 0})                                           // width, height, palette, reserved
		_ = binary.Write(&b, le, [2]uint16{1, 32})                                // planes, bits per pixel
		_ = binary.Write(&b, le, [2]uint32{uint32(len(pngs[i])), uint32(offset)}) // size, offset
		offset += len(pngs[i])
	}
	for _, p := range pngs {
		b.Write(p)
	}
	return b.Bytes()
}
