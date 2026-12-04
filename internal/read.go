package internal

import "fmt"

func hasRange(data []byte, offset, size uint64) bool {
	return offset <= uint64(len(data)) && size <= uint64(len(data))-offset
}

func readU16(data []byte, offset uint64) (uint16, error) {
	if !hasRange(data, offset, 2) {
		return 0, fmt.Errorf("чтение WORD за пределами файла (offset=0x%X)", offset)
	}
	return uint16(data[offset]) | uint16(data[offset+1])<<8, nil
}

func readU32(data []byte, offset uint64) (uint32, error) {
	if !hasRange(data, offset, 4) {
		return 0, fmt.Errorf("чтение DWORD за пределами файла (offset=0x%X)", offset)
	}
	return uint32(data[offset]) |
		uint32(data[offset+1])<<8 |
		uint32(data[offset+2])<<16 |
		uint32(data[offset+3])<<24, nil
}

func readU64(data []byte, offset uint64) (uint64, error) {
	if !hasRange(data, offset, 8) {
		return 0, fmt.Errorf("чтение QWORD за пределами файла (offset=0x%X)", offset)
	}
	return uint64(data[offset]) |
		uint64(data[offset+1])<<8 |
		uint64(data[offset+2])<<16 |
		uint64(data[offset+3])<<24 |
		uint64(data[offset+4])<<32 |
		uint64(data[offset+5])<<40 |
		uint64(data[offset+6])<<48 |
		uint64(data[offset+7])<<56, nil
}
