package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/TheWeeeen/hydrat-client/internal/platform"
	"github.com/TheWeeeen/hydrat-client/internal/profile"
)

type State string

const (
	Idle     State = "idle"
	Starting State = "starting"
	Running  State = "running"
	Stopping State = "stopping"
	Failed   State = "error"
)

type Status struct {
	State State    `json:"state"`
	Error string   `json:"error,omitempty"`
	Log   []string `json:"log"`
}

type Engine struct {
	mu     sync.Mutex
	dir    string
	binary string
	active *process
	status Status
}

type process struct {
	cmd        *exec.Cmd
	done       chan struct{}
	file       *os.File
	partial    string
	closeChild func()
}

func New(dir, binary string) *Engine {
	return &Engine{dir: dir, binary: binary, status: Status{State: Idle}}
}

func (e *Engine) Status() Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	status := e.status
	status.Log = append([]string{}, status.Log...)
	return status
}

func (e *Engine) Start(p profile.Profile, mode string, port int) error {
	return e.StartWithLAN(p, mode, port, LANCredentials{}, nil)
}

func (e *Engine) StartWithLAN(p profile.Profile, mode string, port int, lan LANCredentials, networks []string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.active != nil {
		return errors.New("sing-box уже запущен")
	}
	e.status = Status{State: Starting}
	if err := e.start(p, mode, port, lan, networks); err != nil {
		e.status.State = Failed
		e.status.Error = err.Error()
		return err
	}
	return nil
}

func (e *Engine) start(p profile.Profile, mode string, port int, lan LANCredentials, networks []string) error {
	binary := e.binary
	if binary == "" {
		var err error
		binary, err = FindSingBox()
		if err != nil {
			return errors.New("Не найден sing-box. Распакуйте весь архив Hydrat в одну папку.")
		}
	}
	cfg, err := desktopConfig(p, port, mode)
	if err != nil {
		return err
	}
	if lan != (LANCredentials{}) {
		if lan.Username == "" || lan.Password == "" {
			return errors.New("для доступа из сети нужны имя пользователя и пароль")
		}
		inbounds := cfg["inbounds"].([]any)
		proxy := proxyInbound("0.0.0.0", port, lan)
		if mode == "socks" {
			inbounds[0] = proxy
		} else {
			// Keep replies to directly connected LAN peers off the TUN.
			tun := inbounds[0].(map[string]any)
			excluded := tun["route_exclude_address"].([]string)
			tun["route_exclude_address"] = append(excluded, networks...)
			inbounds = append(inbounds, proxy)
		}
		cfg["inbounds"] = inbounds
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	configPath := filepath.Join(e.dir, "singbox-hydrat.json")
	if err := platform.WritePrivateFile(configPath, append(raw, '\n')); err != nil {
		return fmt.Errorf("не удалось сохранить конфигурацию sing-box: %w", err)
	}
	file, err := os.OpenFile(filepath.Join(e.dir, "sing-box.log"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("не удалось открыть журнал sing-box: %w", err)
	}

	cmd := exec.Command(binary, "run", "-c", configPath)
	cmd.Dir = e.dir
	cmd.WaitDelay = 2 * time.Second
	pending := &process{cmd: cmd, done: make(chan struct{}), file: file}
	output := &processLog{engine: e, process: pending}
	cmd.Stdout, cmd.Stderr = output, output
	closeChild, err := platform.StartChild(cmd, true)
	if err != nil {
		_ = file.Close()
		return fmt.Errorf("не удалось запустить sing-box: %w", err)
	}
	pending.closeChild = closeChild
	e.active = pending
	go e.wait(pending)
	return nil
}

func (e *Engine) wait(p *process) {
	err := p.cmd.Wait()
	p.closeChild()
	_ = p.file.Close()
	e.mu.Lock()
	defer e.mu.Unlock()
	if p.partial != "" {
		e.appendLine(p.partial)
	}
	if e.status.State == Stopping {
		e.status.State = Idle
	} else {
		e.status.State = Failed
		e.status.Error = "sing-box завершился"
		if err != nil {
			e.status.Error += ": " + err.Error()
		}
	}
	e.active = nil
	close(p.done)
}

func (e *Engine) Stop() error {
	e.mu.Lock()
	p := e.active
	if p == nil {
		e.mu.Unlock()
		return nil
	}
	if e.status.State != Stopping {
		e.status.State = Stopping
		_ = platform.Stop(p.cmd.Process)
	}
	e.mu.Unlock()

	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	select {
	case <-p.done:
		return nil
	case <-timer.C:
	}
	if err := p.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	select {
	case <-p.done:
		return nil
	case <-time.After(2 * time.Second):
		return errors.New("не удалось дождаться завершения sing-box")
	}
}

type processLog struct {
	engine  *Engine
	process *process
}

func (w *processLog) Write(data []byte) (int, error) {
	e, p := w.engine, w.process
	// Preserve the pipe even if the log file can no longer be written.
	_, _ = p.file.Write(data)
	e.mu.Lock()
	defer e.mu.Unlock()
	input := p.partial + string(data)
	for {
		line, rest, found := strings.Cut(input, "\n")
		if !found {
			p.partial = limitLine(line)
			break
		}
		e.appendLine(line)
		if e.status.State == Starting && strings.Contains(line, "sing-box started") {
			e.status.State = Running
		}
		input = rest
	}
	return len(data), nil
}

func limitLine(line string) string {
	const max = 4096
	if len(line) > max {
		return line[:max]
	}
	return line
}

var terminalColors = regexp.MustCompile("\x1b\\[[0-9;]*m")

func (e *Engine) appendLine(line string) {
	const max = 150
	if len(e.status.Log) >= max {
		copy(e.status.Log, e.status.Log[1:])
		e.status.Log = e.status.Log[:max-1]
	}
	e.status.Log = append(e.status.Log, limitLine(terminalColors.ReplaceAllString(strings.TrimRight(line, "\r"), "")))
}
