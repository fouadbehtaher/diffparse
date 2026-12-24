// Independent oracle for the tiff family: golang.org/x/image/tiff, which
// shares no code with libtiff. First directory only, like the in-scope probe.
// Digest: w \0 h \0 RGB bytes per pixel \x01 rasterlen \x02, FNV-1a 64.
package main

import (
	"fmt"
	"image"
	"image/draw"
	"os"
	"strconv"

	"golang.org/x/image/tiff"
)

const offset = 1469598103934665603

type fnv struct{ h uint64 }

func (f *fnv) feed(b []byte) {
	h := f.h
	for _, c := range b {
		h = (h ^ uint64(c)) * 1099511628211
	}
	f.h = h
}
func (f *fnv) u64(v uint64) { f.feed([]byte(strconv.FormatUint(v, 10))) }
func (f *fnv) sep(c byte)   { f.feed([]byte{c}) }

func emit(status, reason string, objects int, digest string, detail string) {
	if digest == "" {
		digest = ""
	}
	fmt.Printf("{\"status\":\"%s\",\"reason\":\"%s\",\"objects\":%d,\"digest\":\"%s\",\"detail\":%s}\n",
		status, reason, objects, digest, detail)
}

func limit(name string, dflt int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v > 0 {
		return v
	}
	return dflt
}

func main() {
	if len(os.Args) != 2 {
		emit("reject", "usage", 0, "", "{}")
		return
	}
	f, err := os.Open(os.Args[1])
	if err != nil {
		emit("reject", "open-error", 0, "", "{}")
		return
	}
	defer f.Close()
	cfg, err := tiff.DecodeConfig(f)
	if err != nil {
		emit("reject", "decode-error", 0, "", `{"stage":"config"}`)
		return
	}
	maxPix := limit("DIFF_MAX_PIXELS", 67108864)
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width*cfg.Height > maxPix {
		emit("unsupported", "over-limit", 0, "", "{}")
		return
	}
	if _, err := f.Seek(0, 0); err != nil {
		emit("reject", "seek-error", 0, "", "{}")
		return
	}
	img, err := tiff.Decode(f)
	if err != nil {
		emit("reject", "decode-error", 0, "", `{"stage":"decode"}`)
		return
	}
	b := img.Bounds()
	nrgba := image.NewNRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
	draw.Draw(nrgba, nrgba.Bounds(), img, b.Min, draw.Src)
	var d fnv
	d.h = offset
	d.u64(uint64(b.Dx()))
	d.sep(0)
	d.u64(uint64(b.Dy()))
	d.sep(0)
	for y := 0; y < b.Dy(); y++ {
		row := nrgba.Pix[y*nrgba.Stride:]
		for x := 0; x < b.Dx(); x++ {
			d.feed(row[x*4 : x*4+3])
		}
	}
	d.sep(1)
	d.u64(uint64(b.Dx() * b.Dy() * 3))
	d.sep(2)
	emit("accept", "ok", 1, fmt.Sprintf("%016x", d.h),
		fmt.Sprintf(`{"width":%d,"height":%d}`, b.Dx(), b.Dy()))
}
