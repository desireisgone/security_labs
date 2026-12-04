package internal

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

func parsePE(data []byte) (*peImage, error) {
	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		return nil, errors.New("нет сигнатуры MZ")
	}

	// e_lfanew находится по смещению 0x3C
	peOffset32, err := readU32(data, 0x3C)
	if err != nil {
		return nil, err
	}
	peOffset := uint64(peOffset32)

	// PE сигнатура (4 байта) + coff (20 байт).
	if !hasRange(data, peOffset, 4+20) {
		return nil, errors.New("NT Headers выходят за пределы файла")
	}
	if string(data[peOffset:peOffset+4]) != "PE\x00\x00" {
		return nil, errors.New("неверная сигнатура PE\\0\\0 по адресу e_lfanew")
	}

	coffOffset := peOffset + 4
	numberOfSections, err := readU16(data, coffOffset+2)
	if err != nil {
		return nil, err
	}
	sizeOfOptionalHeader, err := readU16(data, coffOffset+16)
	if err != nil {
		return nil, err
	}

	optionalHeaderOffset := coffOffset + 20
	optionalHeaderSize := uint64(sizeOfOptionalHeader)
	if !hasRange(data, optionalHeaderOffset, optionalHeaderSize) {
		return nil, errors.New("Optional Header выходит за пределы файла")
	}
	if optionalHeaderSize < 2 {
		return nil, errors.New("Optional Header слишком мал")
	}

	magic, err := readU16(data, optionalHeaderOffset)
	if err != nil {
		return nil, err
	}

	var (
		numberOfRvaAndSizesOffset uint64
		dataDirectoryOffset       uint64
		is64                      bool
	)
	switch magic {
	case 0x10B: // PE32 / IMAGE_OPTIONAL_HEADER32
		numberOfRvaAndSizesOffset = 92
		dataDirectoryOffset = 96
	case 0x20B: // PE32+ / IMAGE_OPTIONAL_HEADER64
		numberOfRvaAndSizesOffset = 108
		dataDirectoryOffset = 112
		is64 = true
	default:
		return nil, fmt.Errorf("неподдерживаемая сигнатура Optional Header: 0x%X", magic)
	}

	sizeOfHeaders, err := readU32(data, optionalHeaderOffset+60)
	if err != nil || optionalHeaderSize < 64 {
		return nil, errors.New("в Optional Header отсутствует поле SizeOfHeaders")
	}

	var importRVA, importSize uint32
	if optionalHeaderSize >= numberOfRvaAndSizesOffset+4 {
		numberOfDirectories, readErr := readU32(data, optionalHeaderOffset+numberOfRvaAndSizesOffset)
		if readErr != nil {
			return nil, readErr
		}
		if numberOfDirectories > imageDirectoryEntryImport {
			importEntryOffset := optionalHeaderOffset + dataDirectoryOffset + imageDirectoryEntryImport*8
			if !hasRange(data, importEntryOffset, 8) || importEntryOffset+8 > optionalHeaderOffset+optionalHeaderSize {
				return nil, errors.New("Import Data Directory не помещается в Optional Header")
			}
			importRVA, err = readU32(data, importEntryOffset)
			if err != nil {
				return nil, err
			}
			importSize, err = readU32(data, importEntryOffset+4)
			if err != nil {
				return nil, err
			}
		}
	}

	// Section Table начинается сразу после Optional Header. Её смещение
	// определяется SizeOfOptionalHeader из COFF File Header.
	sectionTableOffset := optionalHeaderOffset + optionalHeaderSize
	sectionTableSize := uint64(numberOfSections) * imageSectionHeaderSize
	if !hasRange(data, sectionTableOffset, sectionTableSize) {
		return nil, errors.New("таблица секций выходит за пределы файла")
	}

	sections := make([]sectionHeader, 0, numberOfSections)
	for i := uint64(0); i < uint64(numberOfSections); i++ {
		off := sectionTableOffset + i*imageSectionHeaderSize
		nameBytes := data[off : off+8]
		nameEnd := 0
		for nameEnd < len(nameBytes) && nameBytes[nameEnd] != 0 {
			nameEnd++
		}
		virtualSize, _ := readU32(data, off+8)
		virtualAddress, _ := readU32(data, off+12)
		sizeOfRawData, _ := readU32(data, off+16)
		pointerToRawData, _ := readU32(data, off+20)

		sections = append(sections, sectionHeader{
			Name:             string(nameBytes[:nameEnd]),
			VirtualSize:      virtualSize,
			VirtualAddress:   virtualAddress,
			SizeOfRawData:    sizeOfRawData,
			PointerToRawData: pointerToRawData,
		})
	}

	return &peImage{
		data:          data,
		is64:          is64,
		sizeOfHeaders: sizeOfHeaders,
		importRVA:     importRVA,
		importSize:    importSize,
		sections:      sections,
	}, nil
}

// rvaToOffset преобразует RVA в файловое смещение.
// Для заголовков RVA совпадает с File Offset. Для секций используется:
// PointerToRawData + (RVA - VirtualAddress).
// Виртуальная часть секции без raw-данных не может быть прочитана из файла.
func (p *peImage) rvaToOffset(rva uint32) (offset, available int, err error) {
	r := uint64(rva)

	if r < uint64(p.sizeOfHeaders) {
		if r >= uint64(len(p.data)) {
			return 0, 0, fmt.Errorf("RVA 0x%X указывает за пределы файла", rva)
		}
		availableBytes := uint64(p.sizeOfHeaders) - r
		if fileBytes := uint64(len(p.data)) - r; availableBytes > fileBytes {
			availableBytes = fileBytes
		}
		return int(r), int(availableBytes), nil
	}

	for _, section := range p.sections {
		sectionStart := uint64(section.VirtualAddress)
		if r < sectionStart {
			continue
		}
		delta := r - sectionStart
		virtualSpan := uint64(section.VirtualSize)
		if uint64(section.SizeOfRawData) > virtualSpan {
			virtualSpan = uint64(section.SizeOfRawData)
		}
		if delta >= virtualSpan {
			continue
		}
		if delta >= uint64(section.SizeOfRawData) {
			return 0, 0, fmt.Errorf("RVA 0x%X находится в виртуальной части секции %q, отсутствующей в файле", rva, section.Name)
		}

		off := uint64(section.PointerToRawData) + delta
		if off >= uint64(len(p.data)) {
			return 0, 0, fmt.Errorf("raw-смещение секции %q выходит за пределы файла", section.Name)
		}
		availableBytes := uint64(section.SizeOfRawData) - delta
		if fileBytes := uint64(len(p.data)) - off; availableBytes > fileBytes {
			availableBytes = fileBytes
		}
		return int(off), int(availableBytes), nil
	}

	return 0, 0, fmt.Errorf("RVA 0x%X не принадлежит заголовкам или секциям", rva)
}

func (p *peImage) readRVA(rva uint32, size uint64) ([]byte, error) {
	offset, available, err := p.rvaToOffset(rva)
	if err != nil {
		return nil, err
	}
	if size > uint64(available) {
		return nil, fmt.Errorf("по RVA 0x%X недостаточно данных: нужно %d, доступно %d", rva, size, available)
	}
	return p.data[offset : offset+int(size)], nil
}

func (p *peImage) readCStringAtRVA(rva uint32) (string, error) {
	offset, available, err := p.rvaToOffset(rva)
	if err != nil {
		return "", err
	}
	limit := available
	if limit > maxImportNameLength {
		limit = maxImportNameLength
	}
	for i := 0; i < limit; i++ {
		if p.data[offset+i] == 0 {
			return string(p.data[offset : offset+i]), nil
		}
	}
	return "", fmt.Errorf("строка по RVA 0x%X не завершена нулевым байтом", rva)
}

func addRVA(base uint32, delta uint64) (uint32, error) {
	value := uint64(base) + delta
	if value > uint64(^uint32(0)) {
		return 0, errors.New("переполнение RVA")
	}
	return uint32(value), nil
}

// parseImports вручную обходит IMAGE_IMPORT_DESCRIPTOR, ILT/IAT и
// IMAGE_IMPORT_BY_NAME, извлекая DLL и имена функций.
func parseImports(p *peImage) ([]importedFunction, error) {
	if p.importRVA == 0 || p.importSize == 0 {
		return nil, nil
	}
	if p.importSize < imageImportDescriptorSize {
		return nil, errors.New("размер Import Directory меньше одного дескриптора")
	}

	pointerSize := uint64(4)
	ordinalFlag := uint64(0x80000000)
	if p.is64 {
		pointerSize = 8
		ordinalFlag = 0x8000000000000000
	}

	found := make([]importedFunction, 0)
	seen := make(map[string]struct{})
	terminated := false
	maxDescriptors := uint64(p.importSize) / imageImportDescriptorSize
	if maxDescriptors > maxImportDescriptors {
		maxDescriptors = maxImportDescriptors
	}

	for i := uint64(0); i < maxDescriptors; i++ {
		descriptorRVA, err := addRVA(p.importRVA, i*imageImportDescriptorSize)
		if err != nil {
			return found, err
		}
		desc, err := p.readRVA(descriptorRVA, imageImportDescriptorSize)
		if err != nil {
			return found, fmt.Errorf("чтение IMAGE_IMPORT_DESCRIPTOR #%d: %w", i, err)
		}

		originalFirstThunk, _ := readU32(desc, 0)
		timeDateStamp, _ := readU32(desc, 4)
		forwarderChain, _ := readU32(desc, 8)
		dllNameRVA, _ := readU32(desc, 12)
		firstThunk, _ := readU32(desc, 16)

		if originalFirstThunk == 0 && timeDateStamp == 0 && forwarderChain == 0 && dllNameRVA == 0 && firstThunk == 0 {
			terminated = true // завершающий полностью нулевой дескриптор
			break
		}
		if dllNameRVA == 0 {
			continue
		}

		dllName, err := p.readCStringAtRVA(dllNameRVA)
		if err != nil {
			return found, fmt.Errorf("чтение имени DLL для дескриптора #%d: %w", i, err)
		}

		// Обычно ILT находится по OriginalFirstThunk. Если он равен нулю,
		// пробуем FirstThunk. В bound-образах этот fallback может содержать
		// уже разрешённые адреса, а не RVA имён, поэтому такие записи пропускаются.
		thunkRVA := originalFirstThunk
		if thunkRVA == 0 {
			thunkRVA = firstThunk
		}
		if thunkRVA == 0 {
			continue
		}

		thunkTerminated := false
		for thunkIndex := uint64(0); thunkIndex < maxThunkEntries; thunkIndex++ {
			entryRVA, err := addRVA(thunkRVA, thunkIndex*pointerSize)
			if err != nil {
				return found, fmt.Errorf("переполнение RVA таблицы импортов DLL %s", dllName)
			}
			entry, err := p.readRVA(entryRVA, pointerSize)
			if err != nil {
				return found, fmt.Errorf("чтение thunk #%d DLL %s: %w", thunkIndex, dllName, err)
			}

			var value uint64
			if p.is64 {
				value, _ = readU64(entry, 0)
			} else {
				v, _ := readU32(entry, 0)
				value = uint64(v)
			}
			if value == 0 {
				thunkTerminated = true
				break
			}

			// IMAGE_ORDINAL_FLAG32/64: импорт по ordinal, имени нет.
			if value&ordinalFlag != 0 {
				continue
			}
			if value > uint64(^uint32(0)) {
				// Частый признак bound IAT в PE32+: это не RVA IMAGE_IMPORT_BY_NAME.
				continue
			}

			// IMAGE_IMPORT_BY_NAME начинается с WORD Hint, затем идёт Name.
			functionNameRVA, err := addRVA(uint32(value), 2)
			if err != nil {
				continue
			}
			functionName, err := p.readCStringAtRVA(functionNameRVA)
			if err != nil {
				// При fallback на FirstThunk это может быть bound-адрес.
				// Не считаем его именем функции.
				if originalFirstThunk == 0 {
					continue
				}
				return found, fmt.Errorf("чтение имени функции из %s: %w", dllName, err)
			}

			if _, ok := networkFunctions[functionName]; !ok {
				continue
			}
			key := strings.ToLower(dllName) + "!" + strings.ToLower(functionName)
			if _, duplicate := seen[key]; duplicate {
				continue
			}
			seen[key] = struct{}{}
			found = append(found, importedFunction{Name: functionName, DLL: dllName})
		}
		if !thunkTerminated {
			return found, fmt.Errorf("таблица импортов DLL %s не завершена нулевым thunk-элементом или превышен лимит", dllName)
		}
	}

	if !terminated && maxDescriptors < maxImportDescriptors {
		return found, errors.New("в Import Directory не найден завершающий нулевой IMAGE_IMPORT_DESCRIPTOR")
	}
	if !terminated && maxDescriptors == maxImportDescriptors {
		return found, errors.New("превышен допустимый лимит дескрипторов импорта")
	}

	sort.Slice(found, func(i, j int) bool {
		if strings.EqualFold(found[i].DLL, found[j].DLL) {
			return found[i].Name < found[j].Name
		}
		return strings.ToLower(found[i].DLL) < strings.ToLower(found[j].DLL)
	})
	return found, nil
}
