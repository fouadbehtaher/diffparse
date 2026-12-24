// Independent oracle for the png family: Go's image/png.
package main

import (
	"fmt"
	"image"
	"image/draw"
	_ "image/png"
	"os"
	"strconv"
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
	fmt.Printf("{\"status\":\"%s\",\"reason\":\"%s\",\"objects\":%d,\"digest\":\"%s\",\"detail\":%s}\n",
		status, reason, objects, digest, detail)
}

func main() {
	if len(os.Args) != 2 {
		emit("reject", "usage", 0, "", "{}")
		return
	}
	fh, err := os.Open(os.Args[1])
	if err != nil {
		emit("reject", "open-error", 0, "", "{}")
		return
	}
	defer fh.Close()
	cfg, _, err := image.DecodeConfig(fh)
	if err != nil {
		emit("reject", "decode-error", 0, "", `{"stage":"config"}`)
		return
	}
	maxPix := 16777216
	if v, err := strconv.Atoi(os.Getenv("DIFF_MAX_PIXELS")); err == nil && v > 0 {
		maxPix = v
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width*cfg.Height > maxPix {
		emit("unsupported", "over-limit", 0, "", "{}")
		return
	}
	if _, err := fh.Seek(0, 0); err != nil {
		emit("reject", "seek-error", 0, "", "{}")
		return
	}
	img, _, err := image.Decode(fh)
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
	d.feed(nrgba.Pix)
	d.sep(1)
	d.u64(uint64(len(nrgba.Pix)))
	d.sep(2)
	emit("accept", "ok", 1, fmt.Sprintf("%016x", d.h),
		fmt.Sprintf(`{"width":%d,"height":%d}`, b.Dx(), b.Dy()))
}
