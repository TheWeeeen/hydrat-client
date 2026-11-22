package ui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/TheWeeeen/hydrat-client/internal/engine"
	"github.com/TheWeeeen/hydrat-client/internal/profile"
)

type fakeEngine struct {
	status engine.Status
	mode   string
}

func (f *fakeEngine) Status() engine.Status { return f.status }
func (f *fakeEngine) Start(_ profile.Profile, mode string, _ int) error {
	f.status.State, f.mode = engine.Running, mode
	return nil
}
func (f *fakeEngine) Stop() error {
	f.status.State = engine.Idle
	return nil
}

func TestAPIConnectionAndPersistence(t *testing.T) {
	dir := t.TempDir()
	fake := &fakeEngine{status: engine.Status{State: engine.Idle}}
	a := &app{dir: dir, engine: fake, settings: settings{Mode: "socks"}, admin: true,
		before: "192.0.2.1", port: 2080, host: "127.0.0.1:12345", token: "test-token"}
	handler := a.handler()
	call := func(method, path string, body any, code int) view {
		t.Helper()
		var data []byte
		if body != nil {
			data, _ = json.Marshal(body)
		}
		request := httptest.NewRequest(method, "http://"+a.host+"/api/"+path, bytes.NewReader(data))
		request.RemoteAddr = "127.0.0.1:1234"
		request.Header.Set("X-Hydrat-Token", a.token)
		answer := httptest.NewRecorder()
		handler.ServeHTTP(answer, request)
		if answer.Code != code {
			t.Fatalf("%s %s: %d: %s", method, path, answer.Code, answer.Body)
		}
		var v view
		if code == http.StatusOK {
			if err := json.Unmarshal(answer.Body.Bytes(), &v); err != nil {
				t.Fatal(err)
			}
		}
		return v
	}
	call("POST", "connect", nil, 400)
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	body := "[Interface]\nPrivateKey = " + key + "\nAddress = 10.44.0.2/32\n[Peer]\nPublicKey = " + key + "\nEndpoint = 127.0.0.1:51820"
	imported := call("POST", "profile", map[string]string{"name": "home.conf", "contents": body}, 200)
	if !imported.Ready || imported.Gateway != "127.0.0.1:51820" || imported.Name != "home.conf" {
		t.Fatalf("unexpected import status: %+v", imported)
	}
	path := filepath.Join(dir, "by-path.conf")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	call("POST", "profile", map[string]string{"path": path}, 200)
	call("POST", "mode", map[string]string{"mode": "tun"}, 200)
	call("POST", "connect", nil, 200)
	if got := call("GET", "status", nil, 200); got.State != engine.Running || fake.mode != "tun" {
		t.Fatalf("unexpected connect status: %+v", got)
	}
	call("POST", "mode", map[string]string{"mode": "socks"}, 400)
	call("POST", "connect", nil, 400)
	if got := call("POST", "disconnect", nil, 200); got.State != engine.Idle {
		t.Fatalf("unexpected disconnect status: %+v", got)
	}
	previous, err := loadSettings(dir)
	if err != nil || previous.Mode != "tun" || previous.Path != path {
		t.Fatalf("settings=%+v, err=%v", previous, err)
	}
	a.settings = previous
	a.refreshProfile()
	if !a.snapshot().Ready {
		t.Fatal("saved profile was not restored")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	a.refreshProfile()
	if a.snapshot().Ready || a.profileError == "" {
		t.Fatal("deleted profile was accepted")
	}
}

func TestAPIRejectsUntrustedRequests(t *testing.T) {
	a := &app{host: "127.0.0.1:12345", token: "test-token"}
	handler := a.handler()
	for _, tc := range []struct{ host, remote, token, origin string }{
		{"attacker.example", "127.0.0.1:5011", a.token, ""},
		{a.host, "192.0.2.1:5011", a.token, ""},
		{a.host, "127.0.0.1:5011", "", ""},
		{a.host, "127.0.0.1:5011", a.token, "https://attacker.example"},
	} {
		r := httptest.NewRequest("POST", "http://"+tc.host+"/api/connect", nil)
		r.RemoteAddr = tc.remote
		r.Header.Set("X-Hydrat-Token", tc.token)
		r.Header.Set("Origin", tc.origin)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("%+v: expected forbidden, got %d", tc, w.Code)
		}
	}
}
