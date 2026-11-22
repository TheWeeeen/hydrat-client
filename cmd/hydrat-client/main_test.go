package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheWeeeen/hydrat-client/internal/engine"
	"github.com/TheWeeeen/hydrat-client/internal/profile"
)

const sampleProfile = `[Interface]
PrivateKey = QFh9aXN2b3JiZ2xvb3B0ZXN0cHJpdmF0ZWtleTEyMzQ1Ng=
Address = 10.44.0.2/32
DNS = 10.44.0.1
MTU = 1420

[Peer]
PublicKey = YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY3ODkwMQ==
Endpoint = 203.0.113.10:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`

func writeProfile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "hydrat-phone.conf")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestParseProfileReadsGatewayFields(t *testing.T) {
	profile, err := profile.Load(writeProfile(t, sampleProfile))
	if err != nil {
		t.Fatal(err)
	}
	if profile.Address != "10.44.0.2/32" || profile.DNS != "10.44.0.1" || profile.MTU != 1420 {
		t.Fatalf("profile=%+v", profile)
	}
	if profile.Endpoint != "203.0.113.10:51820" || profile.Keepalive != 25 {
		t.Fatalf("peer=%+v", profile)
	}
}

func TestParseProfileAddsPrefixAndDefaults(t *testing.T) {
	body := strings.Replace(sampleProfile, "Address = 10.44.0.2/32", "Address = 10.44.0.2", 1)
	body = strings.Replace(body, "DNS = 10.44.0.1\n", "", 1)
	body = strings.Replace(body, "PersistentKeepalive = 25\n", "", 1)
	body = strings.Replace(body, "Endpoint = 203.0.113.10:51820", "Endpoint = gateway.example.net", 1)
	profile, err := profile.Load(writeProfile(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if profile.Address != "10.44.0.2/32" {
		t.Fatalf("address=%q", profile.Address)
	}
	if profile.DNS != "10.44.0.1" || profile.Keepalive != 25 {
		t.Fatalf("defaults not applied: %+v", profile)
	}
	if !strings.HasSuffix(profile.Endpoint, ":51820") {
		t.Fatalf("endpoint=%q", profile.Endpoint)
	}
}

func TestParseProfileRejectsUnsupportedAndBrokenInput(t *testing.T) {
	cases := map[string]string{
		"preshared":  strings.Replace(sampleProfile, "AllowedIPs", "PresharedKey = cHJlc2hhcmVk\nAllowedIPs", 1),
		"no private": strings.Replace(sampleProfile, "PrivateKey = QFh9aXN2b3JiZ2xvb3B0ZXN0cHJpdmF0ZWtleTEyMzQ1Ng=\n", "", 1),
		"bad port":   strings.Replace(sampleProfile, "203.0.113.10:51820", "203.0.113.10:99999", 1),
		"no peer":    strings.Replace(sampleProfile, "PublicKey = YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY3ODkwMQ==\n", "", 1),
	}
	for name, body := range cases {
		if _, err := profile.Load(writeProfile(t, body)); err == nil {
			t.Fatalf("%s: expected an error", name)
		}
	}
	if _, err := profile.Load(filepath.Join(t.TempDir(), "missing.conf")); err == nil {
		t.Fatal("missing profile was accepted")
	}
}

func TestBuildConfigModes(t *testing.T) {
	profile, err := profile.Load(writeProfile(t, sampleProfile))
	if err != nil {
		t.Fatal(err)
	}

	both, warnings := engine.BuildConfig(profile, 2080, map[string]bool{"tun": true, "socks": true})
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	inbounds := both["inbounds"].([]any)
	if len(inbounds) != 2 {
		t.Fatalf("inbounds=%d", len(inbounds))
	}
	tun := inbounds[0].(map[string]any)
	if tun["type"] != "tun" || tun["interface_name"] != "hydrat0" {
		t.Fatalf("tun=%+v", tun)
	}
	mixed := inbounds[1].(map[string]any)
	if mixed["type"] != "mixed" || mixed["listen_port"] != 2080 {
		t.Fatalf("mixed=%+v", mixed)
	}
	if _, ok := both["experimental"]; !ok {
		t.Fatal("tun mode must enable cache_file")
	}
	endpoint := both["endpoints"].([]any)[0].(map[string]any)
	peer := endpoint["peers"].([]any)[0].(map[string]any)
	if peer["address"] != "203.0.113.10" || peer["port"] != 51820 {
		t.Fatalf("peer=%+v", peer)
	}
	if peer["allowed_ips"].([]string)[0] != "0.0.0.0/0" {
		t.Fatalf("allowed_ips=%v", peer["allowed_ips"])
	}
	if peer["persistent_keepalive_interval"] != 25 {
		t.Fatalf("keepalive=%v", peer["persistent_keepalive_interval"])
	}

	socksOnly, _ := engine.BuildConfig(profile, 2080, map[string]bool{"socks": true})
	if len(socksOnly["inbounds"].([]any)) != 1 {
		t.Fatalf("socks-only inbounds=%v", socksOnly["inbounds"])
	}
	if _, ok := socksOnly["experimental"]; ok {
		t.Fatal("socks mode must not write a cache file")
	}

	hostname, warnings := engine.BuildConfig(withEndpoint(profile, "gateway.example.net:51820"), 2080, map[string]bool{"tun": true})
	if len(warnings) == 0 {
		t.Fatal("hostname endpoint in tun mode should warn")
	}
	hostPeer := hostname["endpoints"].([]any)[0].(map[string]any)["peers"].([]any)[0].(map[string]any)
	if hostPeer["address"] != "gateway.example.net" {
		t.Fatalf("peer address=%v", hostPeer["address"])
	}
}

func withEndpoint(profile profile.Profile, endpoint string) profile.Profile {
	profile.Endpoint = endpoint
	return profile
}

func TestParseModes(t *testing.T) {
	modes, err := parseModes("tun, socks")
	if err != nil || !modes["tun"] || !modes["socks"] {
		t.Fatalf("modes=%v err=%v", modes, err)
	}
	if _, err := parseModes("tun,http"); err == nil {
		t.Fatal("unknown mode accepted")
	}
	if _, err := parseModes(" , "); err == nil {
		t.Fatal("empty mode list accepted")
	}
}

func TestConfigIsValidJSONAndKeepsGatewayDNS(t *testing.T) {
	profile, err := profile.Load(writeProfile(t, sampleProfile))
	if err != nil {
		t.Fatal(err)
	}
	config, _ := engine.BuildConfig(profile, 2080, map[string]bool{"tun": true, "socks": true})
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	dns := decoded["dns"].(map[string]any)
	servers := dns["servers"].([]any)
	if servers[0].(map[string]any)["server"] != "10.44.0.1" {
		t.Fatalf("dns=%+v", dns)
	}
}
