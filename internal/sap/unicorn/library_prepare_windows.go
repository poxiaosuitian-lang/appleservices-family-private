package unicorn

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

const (
	peSignature            = 0x00004550
	pe32PlusMagic          = 0x020b
	peImportDirectory      = 1
	peOptionalHeaderOffset = 24
	peDataDirectoryOffset  = 112
	peSizeOfImageOffset    = 56
	peImportDescriptorSize = 20
	peOrdinalFlag64        = uint64(1 << 63)
	memCommit              = 0x1000
	memReserve             = 0x2000
	pageReadWrite          = 0x04
	pageExecuteReadWrite   = 0x40
)

var (
	prepareLibraryMu     sync.Mutex
	originalVirtualAlloc atomic.Uintptr
	virtualAllocHook     = syscall.NewCallback(commitVirtualAlloc)
	virtualProtect       = syscall.NewLazyDLL("kernel32.dll").NewProc("VirtualProtect")
)

// RVAs stay relative to the validated image, including the import directory's
// own bound. No unchecked address is dereferenced by Go.
type peImage struct {
	base, size, imports, importsSize uintptr
}

func prepareLibrary(handle syscall.Handle) error {
	prepareLibraryMu.Lock()
	defer prepareLibraryMu.Unlock()

	image, err := peImports(uintptr(handle))
	if err != nil {
		return err
	}
	virtualAlloc, err := image.findImport("kernel32.dll", "VirtualAlloc")
	if err != nil {
		return err
	}
	currentVirtualAlloc, err := readNativePointer(virtualAlloc)
	if err != nil {
		return err
	}
	if currentVirtualAlloc != virtualAllocHook {
		known := originalVirtualAlloc.Load()
		if known != 0 && known != currentVirtualAlloc {
			return errors.New("VirtualAlloc import changed unexpectedly")
		}
		originalVirtualAlloc.Store(currentVirtualAlloc)
		if err := replaceImport(virtualAlloc, virtualAllocHook); err != nil {
			return fmt.Errorf("replace VirtualAlloc import: %w", err)
		}
	} else if originalVirtualAlloc.Load() == 0 {
		return errors.New("VirtualAlloc hook has no original function")
	}
	return prepareArchitectureLibrary(image)
}

func peImports(base uintptr) (peImage, error) {
	var image peImage
	var dos [64]byte
	if err := readNativeMemory(base, dos[:]); err != nil {
		return image, err
	}
	if binary.LittleEndian.Uint16(dos[:]) != 0x5a4d {
		return image, errors.New("invalid DOS header")
	}
	ntRVA := uintptr(binary.LittleEndian.Uint32(dos[0x3c:]))
	const requiredOptional = peDataDirectoryOffset + (peImportDirectory+1)*8
	if ntRVA < uintptr(len(dos)) || base > ^uintptr(0)-ntRVA || base+ntRVA > ^uintptr(0)-peOptionalHeaderOffset-requiredOptional {
		return image, errors.New("invalid PE header offset")
	}
	var nt [peOptionalHeaderOffset]byte
	if err := readNativeMemory(base+ntRVA, nt[:]); err != nil {
		return image, err
	}
	optionalSize := uintptr(binary.LittleEndian.Uint16(nt[20:]))
	if binary.LittleEndian.Uint32(nt[:]) != peSignature || optionalSize < requiredOptional {
		return image, errors.New("invalid PE header")
	}
	var optional [requiredOptional]byte
	if err := readNativeMemory(base+ntRVA+peOptionalHeaderOffset, optional[:]); err != nil {
		return image, err
	}
	if binary.LittleEndian.Uint16(optional[:]) != pe32PlusMagic {
		return image, errors.New("Unicorn is not a 64-bit PE image")
	}
	image = peImage{
		base:        base,
		size:        uintptr(binary.LittleEndian.Uint32(optional[peSizeOfImageOffset:])),
		imports:     uintptr(binary.LittleEndian.Uint32(optional[peDataDirectoryOffset+peImportDirectory*8:])),
		importsSize: uintptr(binary.LittleEndian.Uint32(optional[peDataDirectoryOffset+peImportDirectory*8+4:])),
	}
	if image.size == 0 || image.size > ^uintptr(0)-base || ntRVA > image.size || peOptionalHeaderOffset+optionalSize > image.size-ntRVA {
		return peImage{}, errors.New("PE headers extend beyond the image")
	}
	if binary.LittleEndian.Uint32(optional[108:]) <= peImportDirectory || image.imports == 0 || image.importsSize < peImportDescriptorSize {
		return peImage{}, errors.New("PE import directory is missing")
	}
	if err := image.checkRange(image.imports, image.importsSize); err != nil {
		return peImage{}, err
	}
	return image, nil
}

func (image peImage) checkRange(rva, size uintptr) error {
	if image.base == 0 || image.size > ^uintptr(0)-image.base || rva > image.size || size > image.size-rva {
		return errors.New("PE data extends beyond the image")
	}
	return nil
}

func (image peImage) read(rva uintptr, buffer []byte) error {
	if err := image.checkRange(rva, uintptr(len(buffer))); err != nil {
		return err
	}
	return readNativeMemory(image.base+rva, buffer)
}

func (image peImage) findImport(dll, function string) (uintptr, error) {
	if err := image.checkRange(image.imports, image.importsSize); err != nil {
		return 0, err
	}
	for offset := uintptr(0); offset <= image.importsSize && peImportDescriptorSize <= image.importsSize-offset; offset += peImportDescriptorSize {
		var descriptor [peImportDescriptorSize]byte
		if err := image.read(image.imports+offset, descriptor[:]); err != nil {
			return 0, err
		}
		nameRVA := uintptr(binary.LittleEndian.Uint32(descriptor[12:]))
		if nameRVA == 0 {
			break
		}
		name, err := image.readString(nameRVA)
		if err != nil {
			return 0, err
		}
		if !strings.EqualFold(name, dll) {
			continue
		}
		namesRVA := uintptr(binary.LittleEndian.Uint32(descriptor[:]))
		addressesRVA := uintptr(binary.LittleEndian.Uint32(descriptor[16:]))
		if namesRVA == 0 || addressesRVA == 0 {
			return 0, errors.New("PE import thunk table is missing")
		}
		for index := uintptr(0); ; index += 8 {
			// Subtraction before addition also keeps slot arithmetic bounded.
			if err := image.checkRange(namesRVA, index); err != nil {
				return 0, err
			}
			if err := image.checkRange(addressesRVA, index); err != nil {
				return 0, err
			}
			var thunk, address [8]byte
			if err := image.read(namesRVA+index, thunk[:]); err != nil {
				return 0, err
			}
			if err := image.read(addressesRVA+index, address[:]); err != nil {
				return 0, err
			}
			nameEntry := binary.LittleEndian.Uint64(thunk[:])
			if nameEntry == 0 {
				break
			}
			if nameEntry&peOrdinalFlag64 != 0 {
				continue
			}
			if nameEntry > uint64(^uint32(0))-2 {
				return 0, errors.New("invalid PE import name RVA")
			}
			name, err := image.readString(uintptr(nameEntry) + 2)
			if err != nil {
				return 0, err
			}
			if name == function {
				return image.base + addressesRVA + index, nil
			}
		}
	}
	return 0, fmt.Errorf("%s!%s import was not found", dll, function)
}

func (image peImage) findPattern(pattern []byte) (uintptr, error) {
	if len(pattern) == 0 || len(pattern) > 4096 {
		return 0, errors.New("invalid instruction pattern size")
	}
	var match uintptr
	found := false
	var tail []byte
	for rva := uintptr(0); rva < image.size; {
		size := min(uintptr(64<<10), image.size-rva)
		block := make([]byte, int(size))
		if err := image.read(rva, block); err != nil {
			return 0, err
		}
		data := append(tail, block...)
		for start := 0; start <= len(data)-len(pattern); {
			index := bytes.Index(data[start:], pattern)
			if index < 0 {
				break
			}
			if found {
				return 0, errors.New("instruction pattern is not unique")
			}
			match, found = image.base+rva-uintptr(len(tail))+uintptr(start+index), true
			start += index + 1
		}
		tail = append([]byte(nil), data[max(0, len(data)-len(pattern)+1):]...)
		rva += size
	}
	if !found {
		return 0, errors.New("instruction pattern was not found")
	}
	return match, nil
}

func (image peImage) readString(rva uintptr) (string, error) {
	var value []byte
	// PE names are short. Bound malformed strings and never read across a page
	// after a terminator that happens to sit at its last readable byte.
	for len(value) < 64<<10 {
		if err := image.checkRange(rva, 1); err != nil {
			return "", err
		}
		address := image.base + rva
		size := min(uintptr(256), image.size-rva, uintptr(os.Getpagesize())-address%uintptr(os.Getpagesize()))
		var block [256]byte
		if err := image.read(rva, block[:size]); err != nil {
			return "", err
		}
		if end := bytes.IndexByte(block[:size], 0); end >= 0 {
			return string(append(value, block[:end]...)), nil
		}
		value = append(value, block[:size]...)
		rva += size
	}
	return "", errors.New("PE string is not terminated")
}

func readNativePointer(address uintptr) (uintptr, error) {
	var data [unsafe.Sizeof(uintptr(0))]byte
	if err := readNativeMemory(address, data[:]); err != nil {
		return 0, err
	}
	if len(data) == 8 {
		return uintptr(binary.LittleEndian.Uint64(data[:])), nil
	}
	return uintptr(binary.LittleEndian.Uint32(data[:])), nil
}

func replaceImport(address, replacement uintptr) error {
	current, err := readNativePointer(address)
	if err != nil || current == replacement {
		return err
	}
	var data [unsafe.Sizeof(uintptr(0))]byte
	if len(data) == 8 {
		binary.LittleEndian.PutUint64(data[:], uint64(replacement))
	} else {
		binary.LittleEndian.PutUint32(data[:], uint32(replacement))
	}
	var oldProtection uint32
	result, _, callErr := virtualProtect.Call(address, uintptr(len(data)), pageReadWrite, uintptr(unsafe.Pointer(&oldProtection)))
	if result == 0 {
		return fmt.Errorf("make import table writable: %w", callErr)
	}
	writeErr := writeNativeMemory(address, data[:])
	var ignored uint32
	result, _, restoreErr := virtualProtect.Call(address, uintptr(len(data)), uintptr(oldProtection), uintptr(unsafe.Pointer(&ignored)))
	if result == 0 {
		return errors.Join(writeErr, fmt.Errorf("restore import table protection: %w", restoreErr))
	}
	return writeErr
}

func commitVirtualAlloc(address, size, allocationType, protection uintptr) uintptr {
	if allocationType == memReserve && protection == pageExecuteReadWrite {
		allocationType |= memCommit
	}
	result, _, _ := syscall.SyscallN(originalVirtualAlloc.Load(), address, size, allocationType, protection)
	return result
}
