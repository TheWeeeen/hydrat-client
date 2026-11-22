//go:build windows

package platform

import (
	"fmt"
	"os/exec"
	"syscall"
	"unsafe"
)

// The layout is JOBOBJECT_EXTENDED_LIMIT_INFORMATION on Windows amd64/arm64.
type extendedJobLimits struct {
	perProcessTime, perJobTime     int64
	flags                          uint32
	minWorkingSet, maxWorkingSet   uintptr
	activeProcessLimit             uint32
	affinity                       uintptr
	priorityClass, schedulingClass uint32
	ioCounters                     [6]uint64
	memoryLimits                   [4]uintptr
}

func StartChild(cmd *exec.Cmd, hidden bool) (func(), error) {
	job, _, err := kernel.NewProc("CreateJobObjectW").Call(0, 0)
	if job == 0 {
		return nil, err
	}
	closeJob := func() { _ = syscall.CloseHandle(syscall.Handle(job)) }
	const killOnClose = 0x2000
	limits := extendedJobLimits{flags: killOnClose}
	const extendedInformation = 9
	if ok, _, err := kernel.NewProc("SetInformationJobObject").Call(job, extendedInformation,
		uintptr(unsafe.Pointer(&limits)), unsafe.Sizeof(limits)); ok == 0 {
		closeJob()
		return nil, err
	}

	const createSuspended = 0x4
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createSuspended, HideWindow: hidden}
	if hidden {
		const createNoWindow = 0x08000000
		cmd.SysProcAttr.CreationFlags |= createNoWindow
	}
	if err := cmd.Start(); err != nil {
		closeJob()
		return nil, err
	}
	if err := attachAndResume(job, uint32(cmd.Process.Pid)); err != nil {
		_ = cmd.Process.Kill()
		// Wait may drain user-provided log writers that need the caller's lock.
		go func() { _ = cmd.Wait() }()
		closeJob()
		return nil, err
	}
	return closeJob, nil
}

func attachAndResume(job uintptr, pid uint32) error {
	const access = 0x0100 | 0x0001 | 0x0800 // SET_QUOTA, TERMINATE, SUSPEND_RESUME
	process, err := syscall.OpenProcess(access, false, pid)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(process)
	if ok, _, err := kernel.NewProc("AssignProcessToJobObject").Call(job, uintptr(process)); ok == 0 {
		return err
	}
	ntdll := syscall.NewLazyDLL("ntdll.dll")
	if status, _, _ := ntdll.NewProc("NtResumeProcess").Call(uintptr(process)); status != 0 {
		return fmt.Errorf("не удалось возобновить sing-box (код 0x%08x)", uint32(status))
	}
	return nil
}
