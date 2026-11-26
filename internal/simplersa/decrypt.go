package simplersa

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

func decryptFile(inputPath, outputPath string, key PrivateKey) error {
	data, err := os.ReadFile(inputPath)
	if err != nil {
		return fmt.Errorf("не удалось прочитать зашифрованный файл: %w", err)
	}

	blocks := strings.Fields(string(data))
	result := make([]byte, len(blocks))
	for i, block := range blocks {
		cipherValue, err := strconv.ParseInt(block, 10, 64)
		if err != nil {
			return fmt.Errorf("ошибка в зашифрованном блоке %d: ожидалось целое число", i)
		}
		if cipherValue >= int64(key.N) {
			return fmt.Errorf("некорректное значение в зашифрованном блоке %d", i)
		}

		plainValue := modPow(int(cipherValue), key.D, key.N)
		if plainValue > 255 {
			return fmt.Errorf("после расшифрования в блоке %d получено недопустимое значение", i)
		}
		result[i] = byte(plainValue)
	}

	if err := os.WriteFile(outputPath, result, 0644); err != nil {
		return fmt.Errorf("не удалось записать расшифрованный файл: %w", err)
	}
	return nil
}
