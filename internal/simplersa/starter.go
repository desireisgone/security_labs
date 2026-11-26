package simplersa

import (
	"fmt"
	"os"
	"path/filepath"
)

const (
	minPrimeStart = 257
	maxPrimeStart = 899
)

var (
	pubPath  = filepath.Join(".", "public_key.json")
	privPath = filepath.Join(".", "private_key.json")
)

func Run() {
	var err error
	switch os.Args[1] {
	case "keygen":
		err = runKeygen()
	case "encrypt":
		err = runEncrypt(os.Args[2])
	case "decrypt":
		err = runDecrypt(os.Args[2])
	default:
		err = fmt.Errorf("неизвестная команда: %s", os.Args[1])
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, "Ошибка:", err)
		os.Exit(1)
	}
}

func runKeygen() error {
	pub, priv, err := generateKeys()
	if err != nil {
		return err
	}

	if err := writeJSONFile(pubPath, pub, 0644); err != nil {
		return fmt.Errorf("не удалось сохранить открытый ключ: %w", err)
	}
	if err := writeJSONFile(privPath, priv, 0600); err != nil {
		return fmt.Errorf("не удалось сохранить закрытый ключ: %w", err)
	}

	fmt.Println("Ключи созданы")
	return nil
}

func runEncrypt(fileToEncrypt string) error {
	var key PublicKey
	if err := readJSONFile(pubPath, &key); err != nil {
		return fmt.Errorf("не удалось прочитать открытый ключ: %w", err)
	}
	if err := encryptFile(fileToEncrypt, "encrypted.txt", key); err != nil {
		return err
	}
	fmt.Println("Файл зашифрован")
	return nil
}

func runDecrypt(fileToDecrypt string) error {
	var key PrivateKey
	if err := readJSONFile(privPath, &key); err != nil {
		return fmt.Errorf("не удалось прочитать закрытый ключ: %w", err)
	}
	if err := decryptFile(fileToDecrypt, "decrypted.txt", key); err != nil {
		return err
	}
	fmt.Println("Файл расшифрован")
	return nil
}
