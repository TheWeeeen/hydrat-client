//go:build windows

package platform

import (
	"debug/pe"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

const CanElevate = true

var (
	shell  = syscall.NewLazyDLL("shell32.dll")
	kernel = syscall.NewLazyDLL("kernel32.dll")
)

func Elevated() bool {
	process, err := syscall.GetCurrentProcess()
	if err != nil {
		return false
	}
	var token syscall.Token
	if err := syscall.OpenProcessToken(process, syscall.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()
	var elevation, size uint32
	const tokenElevation = 20
	err = syscall.GetTokenInformation(token, tokenElevation, (*byte)(unsafe.Pointer(&elevation)), 4, &size)
	return err == nil && elevation != 0
}

func shellExecute(verb, file, args string) error {
	verbPtr, err := syscall.UTF16PtrFromString(verb)
	if err != nil {
		return err
	}
	filePtr, err := syscall.UTF16PtrFromString(file)
	if err != nil {
		return err
	}
	argsPtr, err := syscall.UTF16PtrFromString(args)
	if err != nil {
		return err
	}
	result, _, _ := shell.NewProc("ShellExecuteW").Call(0, uintptr(unsafe.Pointer(verbPtr)), uintptr(unsafe.Pointer(filePtr)), uintptr(unsafe.Pointer(argsPtr)), 0, 1)
	if result <= 32 {
		return fmt.Errorf("Windows отклонила запуск (код %d)", result)
	}
	return nil
}

func OpenBrowser(url string) error { return shellExecute("open", url, "") }

func elevationArgs(address, dir string) string {
	return strings.Join([]string{"-desktop-elevated", syscall.EscapeArg(address), syscall.EscapeArg(dir)}, " ")
}

func Relaunch(address, dir string, connect bool) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	args := elevationArgs(address, dir)
	if connect {
		args += " -connect"
	}
	return shellExecute("runas", exe, args)
}

const PrivilegeHint = "Подтвердите запрос Windows на запуск от администратора."
const ManualElevation = "Запустите Hydrat от имени администратора или выберите «Только прокси»."

func ConfirmHandoff() {}

func TransferOwnership(_ *os.File, _ string) error { return nil }

func IsGUI() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	file, err := pe.Open(exe)
	if err != nil {
		return false
	}
	defer file.Close()
	header, ok := file.OptionalHeader.(*pe.OptionalHeader64)
	return ok && header.Subsystem == 2 // IMAGE_SUBSYSTEM_WINDOWS_GUI
}

func NotifyFatal(message string) {
	body, _ := syscall.UTF16PtrFromString(strings.ReplaceAll(message, "\x00", "�"))
	title, _ := syscall.UTF16PtrFromString("Hydrat")
	const errorForeground = 0x10 | 0x10000
	syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW").Call(0,
		uintptr(unsafe.Pointer(body)), uintptr(unsafe.Pointer(title)), errorForeground)
}

func Stop(p *os.Process) error { return p.Kill() }

func TryLock(file *os.File) (bool, error) {
	var overlapped syscall.Overlapped
	const exclusiveImmediate = 3
	result, _, err := kernel.NewProc("LockFileEx").Call(file.Fd(), exclusiveImmediate, 0, 1, 0, uintptr(unsafe.Pointer(&overlapped)))
	if result != 0 {
		return true, nil
	}
	const lockViolation = syscall.Errno(33)
	if err == lockViolation {
		return false, nil
	}
	return false, err
}

func EngineDir(dir string) (string, func(), error) { return dir, func() {}, nil }
