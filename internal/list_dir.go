package internal

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

func inspectFile(path string) ([]importedFunction, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		return nil, false, nil
	}

	image, err := parsePE(data)
	if err != nil {
		return nil, true, fmt.Errorf("ошибка ручного разбора PE: %w", err)
	}
	functions, err := parseImports(image)
	if err != nil {
		return functions, true, err
	}
	return functions, true, nil
}

func listDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("не удалось открыть каталог %q: %w", dir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%q не является каталогом", dir)
	}

	checkedFiles := 0
	peFiles := 0
	filesWithMatches := 0
	totalMatches := 0

	fmt.Printf("Поиск сетевых импортов в каталоге: %s\n\n", dir)
	err = filepath.WalkDir(dir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			fmt.Fprintf(os.Stderr, "[WARN] %s: %v\n", path, walkErr)
			return nil
		}
		if entry.IsDir() || !entry.Type().IsRegular() {
			return nil
		}

		checkedFiles++
		functions, isPE, inspectErr := inspectFile(path)
		if inspectErr != nil {
			fmt.Fprintf(os.Stderr, "[WARN] %s: %v\n", path, inspectErr)
			if isPE {
				peFiles++
			}
			return nil
		}
		if isPE {
			peFiles++
		}
		if len(functions) == 0 {
			return nil
		}

		filesWithMatches++
		totalMatches += len(functions)
		fmt.Printf("[FOUND] %s\n", path)
		for _, fn := range functions {
			fmt.Printf("        %-38s <- %s\n", fn.Name, fn.DLL)
		}
		fmt.Println()
		return nil
	})
	if err != nil {
		return fmt.Errorf("ошибка обхода каталога: %w", err)
	}

	fmt.Println("Итоги:")
	fmt.Printf("  Проверено файлов:                    %d\n", checkedFiles)
	fmt.Printf("  Распознано PE-файлов:                %d\n", peFiles)
	fmt.Printf("  PE-файлов с сетевыми импортами:      %d\n", filesWithMatches)
	fmt.Printf("  Найдено импортов из списка:          %d\n", totalMatches)
	return nil
}
