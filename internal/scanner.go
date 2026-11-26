package internal

import (
	"bytes"
	"errors"
	"io"
	"os"
)

const HASH_SUM_SIZE = 2

type Result struct {
	CalculatedHash uint16
	SavedHash      uint16
	MarkerOffset   int
}

func ScanFile(filePath string) (Result, error) {
	var res Result

	res.MarkerOffset = -1

	file, err := os.Open(filePath)
	if err != nil {
		return res, err
	}
	defer file.Close()

	fileBytes, err := io.ReadAll(file)
	if err != nil {
		return res, err
	}

	markerIndex := bytes.Index(fileBytes, Marker[:16])
	if markerIndex == -1 {
		return res, errors.New("Missed marker")
	}

	res.MarkerOffset = markerIndex
	if err = calculateHash(fileBytes, &res); err != nil {
		return res, err
	}

	return res, nil
}

func calculateHash(fileBytes []byte, res *Result) error {
	hashsumOffset := res.MarkerOffset + 16

	for i := 0; i < len(fileBytes); i += HASH_SUM_SIZE {
		blockBytes := uint16(fileBytes[i])<<8 | uint16(fileBytes[i+1])

		switch i {
		case hashsumOffset:
			res.SavedHash = blockBytes
			blockBytes = 0
		case hashsumOffset + 1:
			res.SavedHash |= blockBytes >> 8
			blockBytes &= 0x00FF
		case hashsumOffset - 1:
			res.SavedHash |= blockBytes << 8
			blockBytes &= 0xFF00
		}

		res.CalculatedHash ^= blockBytes
	}

	return nil
}
