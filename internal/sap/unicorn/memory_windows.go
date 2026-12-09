package unicorn

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

var (
	getCurrentProcess  = syscall.NewLazyDLL("kernel32.dll").NewProc("GetCurrentProcess")
	readProcessMemory  = syscall.NewLazyDLL("kernel32.dll").NewProc("ReadProcessMemory")
	writeProcessMemory = syscall.NewLazyDLL("kernel32.dll").NewProc("WriteProcessMemory")
)

// DLL and VirtualAlloc addresses belong to Windows, not the Go heap. Keep them
// as integers and let Windows validate access instead of making Go pointers.
func readNativeMemory(address uintptr, buffer []byte) error {
	if len(buffer) == 0 {
		return nil
	}
	if address == 0 || uintptr(len(buffer)-1) > ^uintptr(0)-address {
		return errors.New("invalid native memory range")
	}
	process, _, _ := getCurrentProcess.Call()
	var count uintptr
	ok, _, err := readProcessMemory.Call(process, address, uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)), uintptr(unsafe.Pointer(&count)))
	if ok == 0 {
		return fmt.Errorf("read native memory: %w", err)
	}
	if count != uintptr(len(buffer)) {
		return errors.New("incomplete native memory read")
	}
	return nil
}

func writeNativeMemory(address uintptr, buffer []byte) error {
	if len(buffer) == 0 {
		return nil
	}
	if address == 0 || uintptr(len(buffer)-1) > ^uintptr(0)-address {
		return errors.New("invalid native memory range")
	}
	process, _, _ := getCurrentProcess.Call()
	var count uintptr
	ok, _, err := writeProcessMemory.Call(process, address, uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)), uintptr(unsafe.Pointer(&count)))
	if ok == 0 {
		return fmt.Errorf("write native memory: %w", err)
	}
	if count != uintptr(len(buffer)) {
		return errors.New("incomplete native memory write")
	}
	return nil
}
