package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheWeeeen/hydrat-client/internal/profile"
)

func TestMain(m *testing.M) {
	if role := os.Getenv("HYDRAT_TEST_CHILD"); role != "" && len(os.Args) == 4 && os.Args[1] == "run" && os.Args[2] == "-c" {
		if _, err := os.Stat(os.Args[3]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		if role == "fail" {
			fmt.Fprint(os.Stderr, "fake sing-box startup error")
			os.Exit(7)
		}
		for {
			if _, err := os.Stat("ready"); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		fmt.Fprintln(os.Stdout, "INFO sing-box started (test)")
		for {
			time.Sleep(time.Second)
		}
	}
	os.Exit(m.Run())
}

func waitState(t *testing.T, e *Engine, desired State) Status {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if status := e.Status(); status.State == desired {
			return status
		}
	}
	t.Fatalf("wanted %q, got %+v", desired, e.Status())
	return Status{}
}

func TestEngineLifecycle(t *testing.T) {
	t.Setenv("HYDRAT_TEST_CHILD", "run")
	dir := t.TempDir()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	e := New(dir, binary)
	t.Cleanup(func() { _ = e.Stop() })
	p := profile.Profile{Endpoint: "127.0.0.1:51820"}
	if err := e.Start(p, "socks", 2080); err != nil {
		t.Fatal(err)
	}
	waitState(t, e, Starting)
	if err := e.Start(p, "socks", 2080); err == nil {
		t.Fatal("second child accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, "ready"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	waitState(t, e, Running)
	if err := e.Stop(); err != nil {
		t.Fatal(err)
	}
	waitState(t, e, Idle)
	log, err := os.ReadFile(filepath.Join(dir, "sing-box.log"))
	if err != nil || !strings.Contains(string(log), "sing-box started") {
		t.Fatalf("log=%q, err=%v", log, err)
	}

	t.Setenv("HYDRAT_TEST_CHILD", "fail")
	if err := e.Start(p, "socks", 2080); err != nil {
		t.Fatal(err)
	}
	failed := waitState(t, e, Failed)
	if !strings.Contains(failed.Error, "7") || strings.Join(failed.Log, "") != "fake sing-box startup error" {
		t.Fatalf("unexpected exit status: %+v", failed)
	}
}

func TestConfigBindsProxyToLoopback(t *testing.T) {
	p := profile.Profile{Endpoint: "[2001:db8::2]:51821", Address: "10.44.0.2/32"}
	cfg, _ := BuildConfig(p, 3123, map[string]bool{"socks": true})
	inbounds := cfg["inbounds"].([]any)
	if len(inbounds) != 1 {
		t.Fatalf("unexpected inbounds: %v", inbounds)
	}
	proxy := inbounds[0].(map[string]any)
	if proxy["listen"] != "127.0.0.1" || proxy["listen_port"] != 3123 {
		t.Fatalf("unexpected proxy: %v", proxy)
	}
	peer := cfg["endpoints"].([]any)[0].(map[string]any)["peers"].([]any)[0].(map[string]any)
	if peer["address"] != "2001:db8::2" || peer["port"] != 51821 {
		t.Fatalf("unexpected gateway: %v", peer)
	}
}

func TestDesktopConfigRoutesDNSAndLoopback(t *testing.T) {
	p := profile.Profile{Endpoint: "127.0.0.1:51820", DNS: "10.44.0.1"}
	cfg, err := desktopConfig(p, 2080, "tun")
	if err != nil {
		t.Fatal(err)
	}
	route := cfg["route"].(map[string]any)
	if route["auto_detect_interface"] != false {
		t.Fatal("the loopback gateway must follow the OS loopback route")
	}
	dnsServer := cfg["dns"].(map[string]any)["servers"].([]any)[0].(map[string]any)
	if route["default_domain_resolver"] != dnsServer["tag"] || dnsServer["detour"] != "hydrat" {
		t.Fatalf("DNS must use the WireGuard endpoint: %v", dnsServer)
	}
	dnsRule := route["rules"].([]any)[0].(map[string]any)
	if dnsRule["port"] != 53 || dnsRule["action"] != "hijack-dns" {
		t.Fatalf("unexpected TUN DNS rule: %v", dnsRule)
	}
}
