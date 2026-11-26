package simplersa

import (
	"encoding/json"
	"os"
)

type PublicKey struct {
	N int `json:"n"`
	E int `json:"e"`
}

type PrivateKey struct {
	N int `json:"n"`
	D int `json:"d"`
}

func writeJSONFile(path string, value any, mode os.FileMode) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, mode)
}

func readJSONFile(path string, destination any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, destination); err != nil {
		return err
	}
	return nil
}
