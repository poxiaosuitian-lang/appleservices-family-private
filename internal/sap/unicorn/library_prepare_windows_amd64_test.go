package unicorn

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestAMD64LongjmpAllocationWritesExecutableBytes(t *testing.T) {
	prepareLibraryMu.Lock()
	defer prepareLibraryMu.Unlock()
	kernel := syscall.NewLazyDLL("kernel32.dll")
	original := originalVirtualAlloc.Load()
	originalVirtualAlloc.Store(kernel.NewProc("VirtualAlloc").Addr())
	defer originalVirtualAlloc.Store(original)
	address, err := allocateAMD64Longjmp()
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, len(amd64Longjmp))
	if err := readNativeMemory(address, data); err != nil || !bytes.Equal(data, amd64Longjmp) {
		t.Fatalf("longjmp executable bytes differ: %v", err)
	}
	if again, err := allocateAMD64Longjmp(); err != nil || again != address {
		t.Fatal("longjmp allocation was not reused")
	}
}

func TestCachedUnicornWindowsCompatibility(t *testing.T) {
	path := os.Getenv("APPLESERVICES_TEST_UNICORN_DLL")
	if path == "" {
		t.Skip("set APPLESERVICES_TEST_UNICORN_DLL to a cached, checksum-pinned Unicorn DLL")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	selected, err := artifactFor("windows", "amd64")
	if err != nil || hex.EncodeToString(digest[:]) != selected.librarySHA256 {
		t.Fatal("cached DLL is not the pinned Windows Unicorn artifact")
	}
	// Exercise real import patching, longjmp and emulation without downloading
	// artifacts, starting a worker or accessing an Apple account.
	for attempt := 0; attempt < 2; attempt++ {
		engine, err := newEngine(context.Background(), func(context.Context) (library, error) {
			handle, err := syscall.LoadLibrary(path)
			if err != nil {
				return library{}, err
			}
			if err := prepareLibrary(handle); err != nil {
				_ = syscall.FreeLibrary(handle)
				return library{}, err
			}
			return library{handle: uintptr(handle), close: func() error { return syscall.FreeLibrary(handle) }}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer func() {
				if err := engine.Close(); err != nil {
					t.Error(err)
				}
			}()
			const address = 0x1000000
			code := []byte{0xb8, 42, 0, 0, 0} // mov eax, 42
			if err := engine.MemMap(address, 0x1000); err != nil {
				t.Fatal(err)
			}
			if err := engine.MemWrite(address, code); err != nil {
				t.Fatal(err)
			}
			if err := engine.StartBounded(address, address+uint64(len(code)), time.Second, 10); err != nil {
				t.Fatal(err)
			}
			if result, err := engine.RegRead(RegRAX); err != nil || result != 42 {
				t.Fatalf("emulated RAX=%d, err=%v", result, err)
			}
		}()
	}
}
