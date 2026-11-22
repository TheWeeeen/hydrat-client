//go:build linux

package platform

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"
)

var pkexec, _ = exec.LookPath("pkexec")
var CanElevate = pkexec != ""

const PrivilegeHint = "Подтвердите запрос на повышение прав Linux."
const ManualElevation = "Утилита pkexec не найдена. Закройте Hydrat и запустите его из папки приложения командой sudo ./hydrat-client -no-browser. Откройте ссылку из терминала. Без прав root доступен режим «Только прокси»."

func Elevated() bool { return os.Geteuid() == 0 }

func Relaunch(address, dir string, connect bool) error {
	if !CanElevate {
		return errors.New(ManualElevation)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(pkexec, "/usr/bin/env", "DISPLAY="+os.Getenv("DISPLAY"),
		"XAUTHORITY="+os.Getenv("XAUTHORITY"), exe, "-desktop-elevated", address, dir)
	if connect {
		cmd.Args = append(cmd.Args, "-connect")
	}
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	ready := make(chan error, 1)
	go func() {
		line, readErr := bufio.NewReader(out).ReadString('\n')
		if line == "HYDRAT_ELEVATED_READY\n" {
			ready <- nil
			_ = cmd.Wait()
			return
		}
		ready <- fmt.Errorf("pkexec не подтвердил запуск: %w", errors.Join(readErr, cmd.Wait()))
	}()
	select {
	case err := <-ready:
		return err
	case <-time.After(90 * time.Second):
		_ = cmd.Process.Kill()
		return errors.New("истекло время ожидания подтверждения pkexec")
	}
}

func ConfirmHandoff() { fmt.Println("HYDRAT_ELEVATED_READY") }

func TransferOwnership(file *os.File, dir string) error {
	if os.Getenv("PKEXEC_UID") == "" || !Elevated() {
		return nil
	}
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	owner := info.Sys().(*syscall.Stat_t)
	if owner.Uid == 0 {
		return nil
	}
	if fmt.Sprint(owner.Uid) != os.Getenv("PKEXEC_UID") {
		return errors.New("папка настроек принадлежит другому пользователю")
	}
	return file.Chown(int(owner.Uid), int(owner.Gid))
}

func NotifyFatal(_ string) {}
func IsGUI() bool          { return false }
func StartChild(cmd *exec.Cmd, _ bool) (func(), error) {
	return func() {}, cmd.Start()
}

func OpenBrowser(url string) error {
	cmd := exec.Command("xdg-open", url)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

func Stop(p *os.Process) error { return p.Signal(syscall.SIGTERM) }

func TryLock(file *os.File) (bool, error) {
	err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return false, nil
	}
	return err == nil, err
}

// Keep the elevated child's configuration and working directory private to root.
func EngineDir(dir string) (string, func(), error) {
	if !Elevated() || os.Getenv("PKEXEC_UID") == "" {
		return dir, func() {}, nil
	}
	private, err := os.MkdirTemp("/tmp", "hydrat-engine-")
	return private, func() { _ = os.RemoveAll(private) }, err
}
