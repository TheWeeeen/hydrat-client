package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestUISmoke(t *testing.T) {
	home := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	binary := filepath.Join(home, "hydrat-smoke")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	build := exec.CommandContext(ctx, "go", "build", "-o", binary, ".")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, output)
	}
	for _, name := range []string{"HOME", "XDG_CONFIG_HOME", "APPDATA", "USERPROFILE"} {
		t.Setenv(name, home)
	}
	log, err := os.Create(filepath.Join(home, "smoke.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	cmd := exec.CommandContext(ctx, binary, "-no-browser")
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() {
		exited <- cmd.Wait()
		close(exited)
	}()
	defer func() {
		cancel()
		for range exited {
		}
		if t.Failed() {
			if output, err := os.ReadFile(log.Name()); err == nil {
				t.Logf("launcher output: %s", output)
			}
		}
	}()

	var instance struct{ Host, Token string }
	for instance.Host == "" {
		raw, err := os.ReadFile(filepath.Join(home, "hydrat-client", "instance.json"))
		if err == nil {
			if err := json.Unmarshal(raw, &instance); err != nil {
				t.Fatal(err)
			}
			break
		}
		select {
		case err := <-exited:
			t.Fatal("launcher exited before starting the UI:", err)
		case <-ctx.Done():
			t.Fatal("UI did not start:", ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
	request := func(method, path string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, "http://"+instance.Host+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Hydrat-Token", instance.Token)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	page := request(http.MethodGet, "/")
	body, err := io.ReadAll(page.Body)
	page.Body.Close()
	if err != nil || page.StatusCode != http.StatusOK ||
		!strings.Contains(string(body), `<button class="primary" id="connect" disabled>Подключить</button>`) {
		t.Fatalf("connect button unavailable: HTTP %d, read error: %v", page.StatusCode, err)
	}
	status := request(http.MethodGet, "/api/status")
	var current struct {
		Mode string
		LAN  bool
	}
	err = json.NewDecoder(status.Body).Decode(&current)
	status.Body.Close()
	if err != nil || status.StatusCode != http.StatusOK || current.Mode != "tun" || current.LAN {
		t.Fatalf("unexpected defaults: HTTP %d, %+v, %v", status.StatusCode, current, err)
	}
	stop := request(http.MethodPost, "/api/exit")
	stop.Body.Close()
	if stop.StatusCode != http.StatusOK {
		t.Fatalf("exit: HTTP %d", stop.StatusCode)
	}
	if err := <-exited; err != nil {
		t.Fatal(err)
	}
}
