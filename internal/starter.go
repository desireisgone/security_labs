package internal

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	imageDirectoryEntryImport = 1
	imageImportDescriptorSize = 20
	imageSectionHeaderSize    = 40
	maxImportNameLength       = 4096
	maxImportDescriptors      = 65536
	maxThunkEntries           = 1_000_000

	netFunctionsPath = "./resource/net_functions.txt"
)

var networkFunctions map[string]struct{}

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

func makeNetworkFunctionSet() error {
	file, err := os.Open(netFunctionsPath)
	if err != nil {
		return fmt.Errorf("Не удалось открыть список сетевых функций, %w", err)
	}
	defer file.Close()

	networkFunctions = make(map[string]struct{})

	scanner := bufio.NewReader(file)
	for {
		lineBytes, _, err := scanner.ReadLine()
		line := string(lineBytes)
		if err == io.EOF {
			if len(line) != 0 {
				networkFunctions[strings.TrimSpace(line)] = struct{}{}
			}
			break
		}
		if err != nil {
			return fmt.Errorf("Не удалось прочитать список сетевых функций, %w", err)
		}
		networkFunctions[strings.TrimSpace(line)] = struct{}{}
	}
	return nil
}

func Start() {
	if len(os.Args) < 2 {
		fmt.Println("Путь к каталогу не указан")
		os.Exit(0)
	}
	path := os.Args[1]

	abs, err := filepath.Abs(path)
	if err == nil {
		path = abs
	}
	if err = makeNetworkFunctionSet(); err != nil {
		fmt.Fprintln(os.Stderr, "Ошибка:", err)
		os.Exit(1)
	}

	if err := listDir(path); err != nil {
		fmt.Fprintln(os.Stderr, "Ошибка:", err)
		os.Exit(1)
	}
}
