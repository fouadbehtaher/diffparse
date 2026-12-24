// Independent oracle for the elf family: Go's debug/elf, which shares no code
// with elfutils libelf. Same canonical digest as the in-scope probe.
package main

import (
	"debug/elf"
	"fmt"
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
	f, err := elf.Open(os.Args[1])
	if err != nil {
		emit("reject", "open-error", 0, "", "{}")
		return
	}
	defer f.Close()
	var d fnv
	d.h = offset
	objs := 0
	secs := f.Sections
	for i := 1; i < len(secs); i++ {
		s := secs[i]
		name := s.Name
		if name == "" && s.Name != "" {
			emit("reject", "name-error", objs, "", "{}")
			return
		}
		d.feed([]byte(name))
		d.sep(0)
		d.u64(uint64(s.Type))
		d.sep(0)
		d.u64(s.Size)
		d.sep(0)
		d.u64(uint64(s.Flags))
		d.sep(0)
		var dd fnv
		dd.h = offset
		var got uint64
		if s.Type != elf.SHT_NOBITS {
			data, err := s.Data()
			if err != nil {
				emit("reject", "data-error", objs, "", "{}")
				return
			}
			dd.feed(data)
			got = uint64(len(data))
		}
		d.u64(dd.h)
		d.sep(1)
		d.u64(got)
		d.sep(2)
		objs++
	}
	for _, p := range f.Progs {
		d.u64(uint64(p.Type))
		d.sep(0)
		d.u64(p.Off)
		d.sep(0)
		d.u64(p.Filesz)
		d.sep(2)
	}
	emit("accept", "ok", objs, fmt.Sprintf("%016x", d.h),
		fmt.Sprintf(`{"sections":%d,"phdrs":%d}`, objs, len(f.Progs)))
}
