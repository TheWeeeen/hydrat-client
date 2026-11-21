package main

import (
	"net"
	"strconv"
)

// buildConfig renders a sing-box configuration: a WireGuard endpoint to the
// Hydrat gateway, a proxy selector with failover to a direct outbound, and the
// requested inbounds (TUN for system routing, mixed for a local SOCKS/HTTP proxy).
func buildConfig(profile wgProfile, socksPort int, modes map[string]bool) (map[string]any, []string) {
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
		inbounds = append(inbounds, map[string]any{
			"type":        "mixed",
			"tag":         "mixed-in",
			"listen":      "127.0.0.1",
			"listen_port": socksPort,
		})
	}
	config["inbounds"] = inbounds
	if modes["tun"] {
		config["experimental"] = map[string]any{
			"cache_file": map[string]any{"enabled": true, "path": "cache.db"},
		}
	}
	return config, warnings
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
