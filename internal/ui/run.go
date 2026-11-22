package ui

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/TheWeeeen/hydrat-client/internal/engine"
	"github.com/TheWeeeen/hydrat-client/internal/platform"
)

type Options struct {
	NoBrowser   bool
	ProxyPort   int
	Handoff     string
	ConfigDir   string
	AutoConnect bool
}

type instanceInfo struct {
	Host      string
	Token     string
	ProxyPort int `json:",omitempty"`
}

func (i instanceInfo) url() string { return "http://" + i.Host + "/#" + i.Token }

func (i instanceInfo) valid() bool {
	host, port, err := net.SplitHostPort(i.Host)
	number, portErr := strconv.Atoi(port)
	_, tokenErr := hex.DecodeString(i.Token)
	return err == nil && host == "127.0.0.1" && portErr == nil && number > 0 &&
		number <= 65535 && tokenErr == nil && len(i.Token) == 64
}

func readInstance(path string) (instanceInfo, bool) {
	var info instanceInfo
	body, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(body, &info) != nil {
		return info, false
	}
	return info, info.valid()
}

func reportURL(info instanceInfo, open bool) error {
	fmt.Println(info.url())
	if open {
		if err := platform.OpenBrowser(info.url()); err != nil {
			return fmt.Errorf("не удалось открыть браузер: %w", err)
		}
	}
	return nil
}

func Run(opts Options) error {
	admin := platform.Elevated()
	if opts.Handoff != "" && !admin {
		return errors.New("перезапуск требует повышенных прав")
	}
	dir := opts.ConfigDir
	if dir == "" {
		var err error
		dir, err = platform.ConfigDir()
		if err != nil {
			return err
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(dir, "instance.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()

	infoPath := filepath.Join(dir, "instance.json")
	if opts.Handoff != "" {
		info, ok := readInstance(infoPath)
		if !ok || info.Host != opts.Handoff {
			return errors.New("не удалось восстановить адрес интерфейса Hydrat")
		}
		platform.ConfirmHandoff()
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		acquired, err := platform.TryLock(lock)
		if err != nil {
			return err
		}
		if acquired {
			break
		}
		if opts.Handoff == "" {
			if info, ok := readInstance(infoPath); ok && instanceResponds(info) {
				return reportURL(info, !opts.NoBrowser)
			}
		}
		if time.Now().After(deadline) {
			return errors.New("Hydrat уже запущен, но интерфейс не отвечает")
		}
		time.Sleep(100 * time.Millisecond)
	}

	info := instanceInfo{ProxyPort: opts.ProxyPort}
	address := "127.0.0.1:0"
	if opts.Handoff != "" {
		var ok bool
		info, ok = readInstance(infoPath)
		if !ok || info.Host != opts.Handoff {
			return errors.New("не удалось восстановить адрес интерфейса Hydrat")
		}
		address = info.Host
	} else {
		var token [32]byte
		if _, err := rand.Read(token[:]); err != nil {
			return err
		}
		info.Token = hex.EncodeToString(token[:])
	}
	listener, err := net.Listen("tcp4", address)
	if err != nil {
		return err
	}
	defer listener.Close()
	info.Host = listener.Addr().String()
	raw, err := json.Marshal(info)
	if err != nil {
		return err
	}
	if err := platform.WritePrivateFile(infoPath, raw); err != nil {
		return err
	}

	settings, settingsErr := loadSettings(dir)
	port := info.ProxyPort
	if port <= 0 || port > 65535 {
		port = 2080
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	engineDir, cleanup, err := platform.EngineDir(dir)
	if err != nil {
		return err
	}
	defer cleanup()
	exit := make(chan struct{}, 1)
	a := &app{
		dir: dir, settings: settings, engine: engine.New(engineDir, ""), ctx: ctx,
		host: info.Host, token: info.Token, port: port, admin: admin,
		signalExit: func() { exit <- struct{}{} },
	}
	a.refreshProfile()
	if settingsErr != nil {
		a.profileError = "Не удалось загрузить настройки: " + settingsErr.Error()
	}
	server := &http.Server{
		Handler: a.handler(), ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second,
	}
	if opts.AutoConnect && a.profile.Endpoint != "" {
		if err := a.startConnection(ctx); err != nil {
			a.profileError = err.Error()
		}
	}

	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	if opts.Handoff == "" {
		if err := reportURL(info, !opts.NoBrowser); err != nil {
			if platform.IsGUI() {
				return err
			}
			fmt.Fprintln(os.Stderr, err, "Откройте ссылку из терминала вручную.")
		}
	}
	select {
	case <-ctx.Done():
	case <-exit:
	case err := <-served:
		return errors.Join(err, a.engine.Stop())
	}

	shutdown, end := context.WithTimeout(context.Background(), 6*time.Second)
	defer end()
	if err := server.Shutdown(shutdown); err != nil {
		_ = server.Close()
	}
	a.mu.Lock()
	a.exiting = true
	cancel()
	a.mu.Unlock()
	return a.engine.Stop()
}

func instanceResponds(info instanceInfo) bool {
	req, err := http.NewRequest(http.MethodGet, "http://"+info.Host+"/api/status", nil)
	if err != nil {
		return false
	}
	req.Header.Set("X-Hydrat-Token", info.Token)
	client := &http.Client{Timeout: 400 * time.Millisecond, Transport: &http.Transport{DisableKeepAlives: true}}
	res, err := client.Do(req)
	if err != nil {
		return false
	}
	res.Body.Close()
	return res.StatusCode == http.StatusOK
}

func availableProxyPort(preferred int, lan bool) (int, error) {
	host := "127.0.0.1"
	if lan {
		host = "0.0.0.0"
	}
	listener, err := net.Listen("tcp4", net.JoinHostPort(host, strconv.Itoa(preferred)))
	if err != nil {
		listener, err = net.Listen("tcp4", net.JoinHostPort(host, "0"))
	}
	if err != nil {
		return 0, err
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port, nil
}
