package engine

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/TheWeeeen/hydrat-client/internal/profile"
)

// BuildConfig renders a sing-box configuration: a WireGuard endpoint to the
// Hydrat gateway, a proxy selector with failover to a direct outbound, and the
// requested inbounds (TUN for system routing, mixed for a local SOCKS/HTTP proxy).
func BuildConfig(profile profile.Profile, socksPort int, modes map[string]bool) (map[string]any, []string) {
	var warnings []string
	host, port := splitHostPort(profile.Endpoint)
	if net.ParseIP(host) == nil && modes["tun"] {
		warnings = append(warnings,
			"endpoint is a hostname: in TUN mode sing-box needs to resolve it before the tunnel is up — an IP or /etc/hosts entry is safer")
	}

	endpoint := map[string]any{
		"type":        "wireguard",
		"tag":         "hydrat",
		"system":      false,
		"address":     []string{profile.Address},
		"private_key": profile.PrivateKey,
		"mtu":         profile.MTU,
		"udp_timeout": "5m",
		"peers": []any{map[string]any{
			"address":                       host,
			"port":                          port,
			"public_key":                    profile.ServerKey,
			"allowed_ips":                   []string{"0.0.0.0/0", "::/0"},
			"persistent_keepalive_interval": profile.Keepalive,
		}},
	}

	config := map[string]any{
		"log": map[string]any{"level": "info", "timestamp": true},
		"dns": map[string]any{
			"servers": []any{map[string]any{"type": "udp", "tag": "gateway-dns", "server": profile.DNS}},
			"final":   "gateway-dns",
		},
		"endpoints": []any{endpoint},
		"outbounds": []any{
			map[string]any{"type": "selector", "tag": "proxy", "outbounds": []string{"hydrat", "direct"}, "default": "hydrat"},
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{
			"rules":                 []any{},
			"final":                 "proxy",
			"auto_detect_interface": true,
		},
	}

	inbounds := make([]any, 0, 2)
	if modes["tun"] {
		inbounds = append(inbounds, map[string]any{
			"type":                  "tun",
			"tag":                   "tun-in",
			"interface_name":        "hydrat0",
			"address":               []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"},
			"mtu":                   profile.MTU,
			"auto_route":            true,
			"strict_route":          false,
			"stack":                 "system",
			"route_exclude_address": []string{"10.44.0.0/24"},
		})
	}
	if modes["socks"] {
		inbounds = append(inbounds, proxyInbound("127.0.0.1", socksPort, LANCredentials{}))
	}
	config["inbounds"] = inbounds
	if modes["tun"] {
		config["experimental"] = map[string]any{
			"cache_file": map[string]any{"enabled": true, "path": "cache.db"},
		}
	}
	return config, warnings
}

type LANCredentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func proxyInbound(address string, port int, credentials LANCredentials) map[string]any {
	inbound := map[string]any{
		"type": "mixed", "tag": "mixed-in", "listen": address, "listen_port": port,
	}
	if credentials != (LANCredentials{}) {
		inbound["users"] = []LANCredentials{credentials}
	}
	return inbound
}

func splitHostPort(endpoint string) (string, int) {
	host, portText, err := net.SplitHostPort(endpoint)
	if err != nil {
		return endpoint, 51820
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return host, 51820
	}
	return host, port
}

// desktopConfig uses the gateway DNS through WireGuard. Resolve the gateway
// itself before the tunnel starts so it does not depend on its own DNS.
func desktopConfig(p profile.Profile, port int, mode string) (map[string]any, error) {
	host, endpointPort := splitHostPort(p.Endpoint)
	if net.ParseIP(host) == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(addrs) == 0 {
			return nil, fmt.Errorf("не удалось найти IP шлюза %q", host)
		}
		p.Endpoint = net.JoinHostPort(addrs[0].String(), strconv.Itoa(endpointPort))
	}
	cfg, _ := BuildConfig(p, port, map[string]bool{mode: true})
	dns := cfg["dns"].(map[string]any)
	dns["servers"].([]any)[0].(map[string]any)["detour"] = "hydrat"
	route := cfg["route"].(map[string]any)
	route["default_domain_resolver"] = "gateway-dns"
	// Binding to the default interface misroutes WireGuard UDP for loopback gateways.
	gateway, _ := splitHostPort(p.Endpoint)
	route["auto_detect_interface"] = mode == "tun" && !net.ParseIP(gateway).IsLoopback()
	if mode == "tun" {
		// Route ICMP on Linux and keep Windows DNS on the tunnel adapter.
		cfg["inbounds"].([]any)[0].(map[string]any)["strict_route"] = true
		route["rules"] = []any{map[string]any{"inbound": "tun-in", "port": 53, "action": "hijack-dns"}}
	}
	return cfg, nil
}
