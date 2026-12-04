package internal

import (
	"errors"
	"fmt"
	"strings"
)

type importedFunction struct {
	Name string
	DLL  string
}

type sectionHeader struct {
	Name             string
	VirtualSize      uint32
	VirtualAddress   uint32
	SizeOfRawData    uint32
	PointerToRawData uint32
}

type peImage struct {
	data          []byte
	is64          bool
	sizeOfHeaders uint32
	importRVA     uint32
	importSize    uint32
	sections      []sectionHeader
}

func parsePE(data []byte) (*peImage, error) {
	if len(data) < 0x40 || string(data[:2]) != "MZ" {
		return nil, errors.New("неверный DOS Header")
	}
	peOffset32, _ := readU32(data, 0x3C)
	peOffset := uint64(peOffset32)
	if !hasRange(data, peOffset, 24) || string(data[peOffset:peOffset+4]) != "PE\x00\x00" {
		return nil, errors.New("неверный NT Header")
	}

	coff := peOffset + 4
	numberOfSections, _ := readU16(data, coff+2)
	optionalSize, _ := readU16(data, coff+16)
	optional := coff + 20
	optSize := uint64(optionalSize)
	if optSize < 64 || !hasRange(data, optional, optSize) {
		return nil, errors.New("неверный Optional Header")
	}

	magic, _ := readU16(data, optional)
	countOffset, directoryOffset := uint64(92), uint64(96)
	is64 := false
	switch magic {
	case 0x10B:
	case 0x20B:
		countOffset, directoryOffset, is64 = 108, 112, true
	default:
		return nil, fmt.Errorf("неподдерживаемый формат PE: 0x%X", magic)
	}
	sizeOfHeaders, _ := readU32(data, optional+60)

	var importRVA, importSize uint32
	if optSize >= countOffset+4 {
		count, _ := readU32(data, optional+countOffset)
		if count > imageDirectoryEntryImport {
			if optSize < directoryOffset+16 {
				return nil, errors.New("Import Directory выходит за Optional Header")
			}
			entry := optional + directoryOffset + 8
			importRVA, _ = readU32(data, entry)
			importSize, _ = readU32(data, entry+4)
		}
	}

	sectionTable := optional + optSize
	if !hasRange(data, sectionTable, uint64(numberOfSections)*imageSectionHeaderSize) {
		return nil, errors.New("таблица секций выходит за пределы файла")
	}
	sections := make([]sectionHeader, 0, numberOfSections)
	for i := uint64(0); i < uint64(numberOfSections); i++ {
		off := sectionTable + i*imageSectionHeaderSize
		name := strings.SplitN(string(data[off:off+8]), "\x00", 2)[0]
		virtualSize, _ := readU32(data, off+8)
		virtualAddress, _ := readU32(data, off+12)
		rawSize, _ := readU32(data, off+16)
		rawOffset, _ := readU32(data, off+20)
		sections = append(sections, sectionHeader{
			Name: name, VirtualSize: virtualSize, VirtualAddress: virtualAddress,
			SizeOfRawData: rawSize, PointerToRawData: rawOffset,
		})
	}

	return &peImage{
		data: data, is64: is64, sizeOfHeaders: sizeOfHeaders,
		importRVA: importRVA, importSize: importSize, sections: sections,
	}, nil
}

func (p *peImage) rvaToOffset(rva uint32) (int, int, error) {
	r := uint64(rva)
	fileSize := uint64(len(p.data))

	// заголовки: RVA = File Offset
	if r < uint64(p.sizeOfHeaders) {
		if r >= fileSize {
			return 0, 0, fmt.Errorf("RVA 0x%X выходит за пределы файла", rva)
		}
		available := uint64(p.sizeOfHeaders) - r
		if available > fileSize-r {
			available = fileSize - r
		}
		return int(r), int(available), nil
	}

	// секции: PointerToRawData + RVA - VirtualAddress
	for _, s := range p.sections {
		start := uint64(s.VirtualAddress)
		if r < start {
			continue
		}
		delta := r - start
		span := uint64(s.VirtualSize)
		if uint64(s.SizeOfRawData) > span {
			span = uint64(s.SizeOfRawData)
		}
		if delta >= span {
			continue
		}
		if delta >= uint64(s.SizeOfRawData) {
			return 0, 0, fmt.Errorf("RVA 0x%X не имеет данных в файле (секция %q)", rva, s.Name)
		}

		off := uint64(s.PointerToRawData) + delta
		if off >= fileSize {
			return 0, 0, fmt.Errorf("смещение секции %q выходит за пределы файла", s.Name)
		}
		available := uint64(s.SizeOfRawData) - delta
		if available > fileSize-off {
			available = fileSize - off
		}
		return int(off), int(available), nil
	}
	return 0, 0, fmt.Errorf("RVA 0x%X не найдена в заголовках или секциях", rva)
}

func (p *peImage) readRVA(rva uint32, size uint64) ([]byte, error) {
	off, available, err := p.rvaToOffset(rva)
	if err != nil {
		return nil, err
	}
	if size > uint64(available) {
		return nil, fmt.Errorf("недостаточно данных по RVA 0x%X", rva)
	}
	return p.data[off : off+int(size)], nil
}

func (p *peImage) readCStringAtRVA(rva uint32) (string, error) {
	off, available, err := p.rvaToOffset(rva)
	if err != nil {
		return "", err
	}
	for i := 0; i < available; i++ {
		if p.data[off+i] == 0 {
			return string(p.data[off : off+i]), nil
		}
	}
	return "", fmt.Errorf("строка по RVA 0x%X не завершена нулём", rva)
}

func parseImports(p *peImage) ([]importedFunction, error) {
	if p.importRVA == 0 || p.importSize == 0 {
		return nil, nil
	}
	if p.importSize < imageImportDescriptorSize {
		return nil, errors.New("слишком маленькая Import Directory")
	}

	pointerSize, ordinalFlag := uint32(4), uint64(0x80000000)
	if p.is64 {
		pointerSize, ordinalFlag = 8, 0x8000000000000000
	}
	maxDescriptors := uint32(p.importSize) / imageImportDescriptorSize

	found := make([]importedFunction, 0)
	terminated := false
	for i := uint32(0); i < maxDescriptors; i++ {
		descRVA := p.importRVA + i*imageImportDescriptorSize
		desc, err := p.readRVA(descRVA, imageImportDescriptorSize)
		if err != nil {
			return found, fmt.Errorf("дескриптор импорта #%d: %w", i, err)
		}

		originalThunk, _ := readU32(desc, 0)
		timestamp, _ := readU32(desc, 4)
		forwarder, _ := readU32(desc, 8)
		dllRVA, _ := readU32(desc, 12)
		firstThunk, _ := readU32(desc, 16)
		if originalThunk|timestamp|forwarder|dllRVA|firstThunk == 0 {
			terminated = true
			break
		}
		if dllRVA == 0 {
			continue
		}

		dll, err := p.readCStringAtRVA(dllRVA)
		if err != nil {
			return found, fmt.Errorf("имя DLL #%d: %w", i, err)
		}
		thunkRVA := originalThunk
		if thunkRVA == 0 {
			thunkRVA = firstThunk
		}
		if thunkRVA == 0 {
			continue
		}

		thunkEnded := false
		for j := uint32(0); ; j++ {
			entryRVA := thunkRVA + j*pointerSize
			entry, err := p.readRVA(entryRVA, uint64(pointerSize))
			if err != nil {
				return found, fmt.Errorf("таблица импортов %s: %w", dll, err)
			}

			var value uint64
			if p.is64 {
				value, _ = readU64(entry, 0)
			} else {
				v, _ := readU32(entry, 0)
				value = uint64(v)
			}
			if value == 0 {
				thunkEnded = true
				break
			}
			if value&ordinalFlag != 0 || value > uint64(^uint32(0)) {
				continue
			}

			nameRVA := uint32(value) + 2
			name, err := p.readCStringAtRVA(nameRVA)
			if err != nil {
				if originalThunk == 0 {
					continue
				}
				return found, fmt.Errorf("имя функции из %s: %w", dll, err)
			}
			if _, ok := networkFunctions[name]; ok {
				found = append(found, importedFunction{Name: name, DLL: dll})
			}
		}
		if !thunkEnded {
			return found, fmt.Errorf("таблица импортов %s не завершена нулевым элементом", dll)
		}
	}
	if !terminated {
		return found, errors.New("Import Directory не завершена нулевым дескриптором")
	}
	return found, nil
}
