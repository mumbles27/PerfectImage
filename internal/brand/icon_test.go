package brand

import (
	"bytes"
	"encoding/binary"
	"image/png"
	"testing"
)

func TestICOStructure(t *testing.T) {
	sizes := []int{16, 32, 256}
	ico := ICO(StatusOK, sizes...)
	le := binary.LittleEndian
	if le.Uint16(ico[0:]) != 0 || le.Uint16(ico[2:]) != 1 || int(le.Uint16(ico[4:])) != len(sizes) {
		t.Fatalf("bad header % x", ico[:6])
	}
	for i, s := range sizes {
		e := ico[6+16*i:]
		w := int(e[0])
		if w == 0 {
			w = 256
		}
		size, off := le.Uint32(e[8:]), le.Uint32(e[12:])
		img, err := png.Decode(bytes.NewReader(ico[off : off+size]))
		if err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
		if w != s || img.Bounds().Dx() != s || img.Bounds().Dy() != s {
			t.Errorf("entry %d: dir says %d, image is %v, want %d", i, w, img.Bounds(), s)
		}
	}
}

// The corners are transparent and the centre opaque.
func TestImageShape(t *testing.T) {
	img := Image(64, StatusNone)
	if img.NRGBAAt(0, 0).A != 0 {
		t.Error("corner is not transparent")
	}
	if img.NRGBAAt(32, 40).A != 0xff {
		t.Error("centre is not opaque")
	}
	if c := Image(64, StatusStopped).NRGBAAt(49, 49); c.R < 0xc0 || c.G > 0x80 {
		t.Errorf("stopped dot is not red: %v", c)
	}
}
