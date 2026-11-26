package internal

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func SelfPatchAndRestart(exePath string, hashSum uint16, markerOffset int) error {
	input, err := os.ReadFile(exePath)
	if err != nil {
		return err
	}

	binary.BigEndian.PutUint16(input[markerOffset+16:markerOffset+18], hashSum)

	tempExe := filepath.Join(filepath.Dir(exePath), "integrity_patcher")
	err = os.WriteFile(tempExe, input, os.ModePerm)
	if err != nil {
		return err
	}
	cmd := exec.Command("codesign", "--force", "-s", "-", tempExe)
	_ = cmd.Run()

	cmd = exec.Command(tempExe, "--update-mode", exePath)
	err = cmd.Start()
	if err != nil {
		return err
	}

	os.Exit(0)
	return nil
}

func ExecuteUpdate(originalExePath string) {
	time.Sleep(1 * time.Second)

	currentExe, err := os.Executable()
	if err != nil {
		fmt.Println("a")
		os.Exit(1)
	}

	patchedData, err := os.ReadFile(currentExe)
	if err != nil {
		fmt.Println("b")
		os.Exit(1)
	}

	err = os.WriteFile(originalExePath, patchedData, os.ModePerm)
	if err != nil {
		fmt.Println("c")
		os.Exit(1)
	}

	os.Remove(currentExe)
	os.Exit(0)
}
