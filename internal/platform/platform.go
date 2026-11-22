package platform

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

func ConfigDir() (string, error) {
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, "hydrat-client"), err
}

func ReportFatal(dir, reason, hint string, err error) {
	message := reason
	if err != nil {
		message += "\n" + err.Error()
	}
	message += "\n\n" + hint
	fmt.Fprintln(os.Stderr, message)
	if !IsGUI() {
		return
	}
	if dir == "" {
		dir, _ = ConfigDir()
	}
	if dir != "" && os.MkdirAll(dir, 0o700) == nil {
		file, openErr := os.OpenFile(filepath.Join(dir, "hydrat-client.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if openErr == nil {
			_, _ = fmt.Fprintln(file, message)
			_ = file.Close()
		} else {
			fmt.Fprintln(os.Stderr, openErr)
		}
	}
	NotifyFatal(message)
}

func WritePrivateFile(path string, body []byte) error {
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".hydrat-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(body)
	if err := errors.Join(err, TransferOwnership(file, dir), file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}
