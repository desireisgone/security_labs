package simplersa

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

func encryptFile(inputPath, outputPath string, key PublicKey) error {
	data, err := os.ReadFile(inputPath)
	if err != nil {
		return fmt.Errorf("не удалось прочитать исходный файл: %w", err)
	}

	var result strings.Builder
	for i, value := range data {
		if i > 0 {
			result.WriteByte(' ')
		}
		cipherValue := modPow(int(value), key.E, key.N)
		result.WriteString(strconv.FormatInt(int64(cipherValue), 10))
	}

	if err := os.WriteFile(outputPath, []byte(result.String()), 0644); err != nil {
		return fmt.Errorf("не удалось записать зашифрованный файл: %w", err)
	}
	return nil
}
