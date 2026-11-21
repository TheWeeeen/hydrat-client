package main

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// wgProfile is the subset of a WireGuard client profile the launcher needs.
type wgProfile struct {
	PrivateKey string
	Address    string
	MTU        int
	DNS        string
	ServerKey  string
	Endpoint   string
	Keepalive  int
}

const (
	defaultKeepalive    = 25
	defaultEndpointPort = 51820
)

// parseProfile reads a wg-quick style .conf issued by the Hydrat panel.
func parseProfile(path string) (wgProfile, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return wgProfile{}, fmt.Errorf("read profile: %w", err)
	}
	profile := wgProfile{MTU: 1420}
	section := ""
	hasPeerKey, hasPreshared := false, false
	for _, raw := range strings.Split(string(body), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[]"))
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch section {
		case "interface":
			switch key {
			case "PrivateKey":
				profile.PrivateKey = value
			case "Address":
				profile.Address = firstValue(value)
			case "MTU":
				if mtu, err := strconv.Atoi(value); err == nil && mtu > 0 {
					profile.MTU = mtu
				}
			case "DNS":
				profile.DNS = firstValue(value)
			}
		case "peer":
			switch key {
			case "PublicKey":
				profile.ServerKey = value
				hasPeerKey = value != ""
			case "Endpoint":
				profile.Endpoint = value
			case "PresharedKey":
				hasPreshared = value != ""
			case "PersistentKeepalive":
				if keepalive, err := strconv.Atoi(value); err == nil && keepalive >= 0 {
					profile.Keepalive = keepalive
				}
			}
		}
	}
	switch {
	case profile.PrivateKey == "":
		return wgProfile{}, fmt.Errorf("profile has no Interface.PrivateKey")
	case !hasPeerKey:
		return wgProfile{}, fmt.Errorf("profile has no Peer.PublicKey")
	case profile.Endpoint == "":
		return wgProfile{}, fmt.Errorf("profile has no Peer.Endpoint")
	case profile.Address == "":
		return wgProfile{}, fmt.Errorf("profile has no Interface.Address")
	case hasPreshared:
		return wgProfile{}, fmt.Errorf("WireGuard PresharedKey is not supported by sing-box endpoints; ask the gateway for a profile without it")
	}
	// The gateway config may carry a bare host (no port); WireGuard clients
	// then assume 51820.
	endpoint := profile.Endpoint
	if _, _, err := net.SplitHostPort(endpoint); err != nil {
		if strings.Contains(endpoint, ":") {
			return wgProfile{}, fmt.Errorf("invalid endpoint %q: %w", endpoint, err)
		}
		endpoint = net.JoinHostPort(endpoint, strconv.Itoa(defaultEndpointPort))
	}
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return wgProfile{}, fmt.Errorf("invalid endpoint %q: %w", endpoint, err)
	}
	if parsedPort, err := strconv.Atoi(port); err != nil || parsedPort < 1 || parsedPort > 65535 {
		return wgProfile{}, fmt.Errorf("invalid endpoint port in %q", endpoint)
	}
	profile.Endpoint = net.JoinHostPort(host, port)
	if profile.DNS == "" {
		profile.DNS = "10.44.0.1"
	}
	if profile.Keepalive == 0 {
		profile.Keepalive = defaultKeepalive
	}
	if !strings.Contains(profile.Address, "/") {
		profile.Address += "/32"
	}
	return profile, nil
}

func firstValue(value string) string {
	first, _, _ := strings.Cut(value, ",")
	return strings.TrimSpace(first)
}
