package unicorn

import (
	"bytes"
	"encoding/binary"
	"os"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

func nativeFixture(t *testing.T, data []byte) uintptr {
	t.Helper()
	kernel := syscall.NewLazyDLL("kernel32.dll")
	base, _, err := kernel.NewProc("VirtualAlloc").Call(0, uintptr(len(data)), memReserve|memCommit, pageReadWrite)
	if base == 0 {
		t.Fatalf("allocate fixture: %v", err)
	}
	t.Cleanup(func() {
		if ok, _, err := kernel.NewProc("VirtualFree").Call(base, 0, 0x8000); ok == 0 {
			t.Errorf("release fixture: %v", err)
		}
	})
	if err := writeNativeMemory(base, data); err != nil {
		t.Fatal(err)
	}
	return base
}

func nativeProtection(t *testing.T, address, size uintptr, protection uint32) uint32 {
	t.Helper()
	var previous uint32
	if ok, _, err := virtualProtect.Call(address, size, uintptr(protection), uintptr(unsafe.Pointer(&previous))); ok == 0 {
		t.Fatalf("protect fixture: %v", err)
	}
	return previous
}

func peFixture() []byte {
	data := make([]byte, 0x2000)
	binary.LittleEndian.PutUint16(data, 0x5a4d)
	binary.LittleEndian.PutUint32(data[0x3c:], 0x80)
	binary.LittleEndian.PutUint32(data[0x80:], peSignature)
	binary.LittleEndian.PutUint16(data[0x80+20:], 240)
	optional := data[0x80+peOptionalHeaderOffset:]
	binary.LittleEndian.PutUint16(optional, pe32PlusMagic)
	binary.LittleEndian.PutUint32(optional[peSizeOfImageOffset:], uint32(len(data)))
	binary.LittleEndian.PutUint32(optional[108:], 16)
	binary.LittleEndian.PutUint32(optional[120:], 0x200)
	binary.LittleEndian.PutUint32(optional[124:], 2*peImportDescriptorSize)
	binary.LittleEndian.PutUint32(data[0x200:], 0x400)
	binary.LittleEndian.PutUint32(data[0x200+12:], 0x300)
	binary.LittleEndian.PutUint32(data[0x200+16:], 0x500)
	copy(data[0x300:], "KERNEL32.dll\x00")
	binary.LittleEndian.PutUint64(data[0x400:], 0x600)
	binary.LittleEndian.PutUint64(data[0x500:], 0x12345678)
	copy(data[0x602:], "VirtualAlloc\x00")
	return data
}

func TestPEImportResolutionAndProtectionRestoration(t *testing.T) {
	base := nativeFixture(t, peFixture())
	image, err := peImports(base)
	if err != nil {
		t.Fatal(err)
	}
	address, err := image.findImport("kernel32.dll", "VirtualAlloc")
	if err != nil || address != base+0x500 {
		t.Fatalf("resolve fixture import: address=%#x err=%v", address, err)
	}
	nativeProtection(t, base, image.size, 0x02) // PAGE_READONLY
	if err := replaceImport(address, 0x87654321); err != nil {
		t.Fatal(err)
	}
	if got, err := readNativePointer(address); err != nil || got != 0x87654321 {
		t.Fatalf("patched import: %#x, %v", got, err)
	}
	if got := nativeProtection(t, base, image.size, pageReadWrite); got != 0x02 {
		t.Fatalf("import patch did not restore read-only protection: %#x", got)
	}
}

func TestPERejectsMalformedHeadersAndImports(t *testing.T) {
	cases := []struct {
		name   string
		mutate func([]byte)
	}{
		{"DOS signature", func(b []byte) { b[0] = 0 }},
		{"NT offset", func(b []byte) { binary.LittleEndian.PutUint32(b[0x3c:], 0xfffffff0) }},
		{"optional header size", func(b []byte) { binary.LittleEndian.PutUint16(b[0x80+20:], 2) }},
		{"image size", func(b []byte) { binary.LittleEndian.PutUint32(b[0x98+56:], 0x90) }},
		{"directory count", func(b []byte) { binary.LittleEndian.PutUint32(b[0x98+108:], 1) }},
		{"directory outside image", func(b []byte) { binary.LittleEndian.PutUint32(b[0x98+120:], 0xfffffff0) }},
		{"directory size", func(b []byte) { binary.LittleEndian.PutUint32(b[0x98+124:], 19) }},
		{"DLL name RVA", func(b []byte) { binary.LittleEndian.PutUint32(b[0x20c:], 0xfffffff0) }},
		{"thunk RVA", func(b []byte) { binary.LittleEndian.PutUint32(b[0x200:], 0xfffffff0) }},
		{"name RVA overflow", func(b []byte) { binary.LittleEndian.PutUint64(b[0x400:], 0x1fffffffe) }},
		{"name outside image", func(b []byte) { binary.LittleEndian.PutUint64(b[0x400:], 0x1fff) }},
		{"unterminated name", func(b []byte) {
			binary.LittleEndian.PutUint64(b[0x400:], 0x1ff0)
			copy(b[0x1ff2:], bytes.Repeat([]byte{'X'}, 14))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := peFixture()
			tc.mutate(data)
			base := nativeFixture(t, data)
			image, err := peImports(base)
			if err == nil {
				_, err = image.findImport("kernel32.dll", "VirtualAlloc")
			}
			if err == nil {
				t.Fatal("malformed image was accepted")
			}
		})
	}
}

func TestPEImportSearchStaysInsideDirectory(t *testing.T) {
	data := peFixture()
	// A valid-looking target after the declared directory must not be visited.
	copy(data[0x200+peImportDescriptorSize:], data[0x200:0x200+peImportDescriptorSize])
	copy(data[0x300:], "otherlib.dll\x00")
	binary.LittleEndian.PutUint32(data[0x200+peImportDescriptorSize+12:], 0x320)
	copy(data[0x320:], "KERNEL32.dll\x00")
	binary.LittleEndian.PutUint32(data[0x98+124:], peImportDescriptorSize)
	image, err := peImports(nativeFixture(t, data))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := image.findImport("kernel32.dll", "VirtualAlloc"); err == nil {
		t.Fatal("import search escaped the declared directory")
	}
}

func TestNativeMemoryRejectsInaccessiblePagesAndOverflow(t *testing.T) {
	for _, address := range []uintptr{0, 1, ^uintptr(0) - 1} {
		buffer := make([]byte, 16)
		if err := readNativeMemory(address, buffer); err == nil {
			t.Errorf("read accepted invalid address %#x", address)
		}
		if err := writeNativeMemory(address, buffer); err == nil {
			t.Errorf("write accepted invalid address %#x", address)
		}
	}
	pageSize := os.Getpagesize()
	base := nativeFixture(t, make([]byte, pageSize*2))
	nativeProtection(t, base+uintptr(pageSize), uintptr(pageSize), 0x01) // PAGE_NOACCESS
	if err := readNativeMemory(base+uintptr(pageSize)-4, make([]byte, 8)); err == nil {
		t.Fatal("read crossed an inaccessible page")
	}
	if _, err := peImports(base + uintptr(pageSize)); err == nil {
		t.Fatal("PE parsing accepted an inaccessible header")
	}
	if err := replaceImport(base+uintptr(pageSize), 1); err == nil {
		t.Fatal("patch accepted an inaccessible import")
	}
	// Reading a terminated string must not touch the following no-access page.
	image := peImage{base: base, size: uintptr(pageSize * 2)}
	if value, err := image.readString(uintptr(pageSize) - 1); err != nil || value != "" {
		t.Fatalf("page-end terminated string: %q, %v", value, err)
	}
	if _, err := image.findPattern([]byte{1, 2, 3}); err == nil {
		t.Fatal("pattern scan accepted an inaccessible image")
	}
}

func TestPEPatternSearchRejectsOverlappingDuplicatesAndFindsChunkBoundary(t *testing.T) {
	for _, data := range [][]byte{[]byte("AAAA"), append(bytes.Repeat([]byte{'B'}, 65534), []byte("ABCD")...)} {
		base := nativeFixture(t, data)
		image := peImage{base: base, size: uintptr(len(data))}
		if len(data) == 4 {
			if _, err := image.findPattern([]byte("AAA")); err == nil || !strings.Contains(err.Error(), "not unique") {
				t.Fatal("overlapping instruction matches were treated as unique")
			}
		} else if got, err := image.findPattern([]byte("ABCD")); err != nil || got != base+65534 {
			t.Fatalf("cross-chunk pattern: %#x, %v", got, err)
		}
	}
}
