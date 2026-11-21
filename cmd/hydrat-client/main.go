// Command hydrat-client is a small cross-platform launcher for a Hydrat
// WireGuard gateway. It reads a WireGuard client profile (.conf) issued by the
// gateway panel, writes a sing-box configuration (TUN for system-wide routing or
// a local SOCKS proxy) and can run it directly.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const version = "0.1.0"

type options struct {
	profile   string
	out       string
	only      string
	socksPort int
	run       bool
	showVer   bool
}

func main() {
	var opts options
	flags := flag.NewFlagSet("hydrat-client", flag.ContinueOnError)
	flags.StringVar(&opts.profile, "profile", "", "WireGuard profile from the Hydrat panel (.conf)")
	flags.StringVar(&opts.out, "out", ".", "where to write singbox-hydrat.json")
	flags.StringVar(&opts.only, "only", "tun,socks", "comma separated: tun,socks")
	flags.IntVar(&opts.socksPort, "socks-port", 2080, "local SOCKS/Mixed port")
	flags.BoolVar(&opts.run, "run", false, "start sing-box after writing the config")
	flags.BoolVar(&opts.showVer, "version", false, "print version")
	flags.Usage = usage(flags)
	if err := flags.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	if opts.showVer {
		fmt.Printf("hydrat-client %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		return
	}
	if opts.profile == "" {
		flags.Usage()
		os.Exit(2)
	}
	if err := execute(opts); err != nil {
		fmt.Fprintln(os.Stderr, "error: "+err.Error())
		os.Exit(1)
	}
}

func usage(flags *flag.FlagSet) func() {
	return func() {
		fmt.Fprintf(flags.Output(), "hydrat-client %s — WireGuard gateway client\n\n", version)
		fmt.Fprintf(flags.Output(), "usage: hydrat-client -profile hydrat-phone.conf [-out DIR] [-only tun,socks] [-socks-port 2080] [-run]\n\n")
		flags.PrintDefaults()
	}
}

func execute(opts options) error {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		return fmt.Errorf("this build targets linux and windows; you are on %s (build from source: go build ./cmd/hydrat-client)", runtime.GOOS)
	}
	peer, err := parseProfile(opts.profile)
	if err != nil {
		return err
	}
	modes, err := parseModes(opts.only)
	if err != nil {
		return err
	}
	cfg, warnings := buildConfig(peer, opts.socksPort, modes)
	for _, warning := range warnings {
		fmt.Fprintln(os.Stderr, "warning: "+warning)
	}
	if err := os.MkdirAll(opts.out, 0o700); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	configPath := filepath.Join(opts.out, "singbox-hydrat.json")
	if err := os.WriteFile(configPath, append(raw, '\n'), 0o600); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	fmt.Printf("config: %s\n", configPath)
	fmt.Printf("gateway: %s → %s, mtu %d\n", peer.Endpoint, peer.Address, peer.MTU)
	if modes["socks"] {
		fmt.Printf("local proxy: socks5 127.0.0.1:%d\n", opts.socksPort)
	}
	if modes["tun"] {
		fmt.Println("tun mode: all system traffic (needs root/Administrator)")
	}
	if !opts.run {
		fmt.Println("\nnext: sing-box check -c " + configPath + "\n      sing-box run -c " + configPath)
		return nil
	}
	return runSingBox(configPath)
}

func parseModes(value string) (map[string]bool, error) {
	modes := map[string]bool{}
	for _, mode := range strings.Split(value, ",") {
		mode = strings.ToLower(strings.TrimSpace(mode))
		switch mode {
		case "":
			continue
		case "tun", "socks":
			modes[mode] = true
		default:
			return nil, fmt.Errorf("unknown mode %q (allowed: tun, socks)", mode)
		}
	}
	if len(modes) == 0 {
		return nil, errors.New("at least one mode is required: tun, socks")
	}
	return modes, nil
}

func runSingBox(configPath string) error {
	binary, err := findSingBox()
	if err != nil {
		return err
	}
	fmt.Printf("\nstarting %s\n", binary)
	command := exec.Command(binary, "run", "-c", configPath)
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	command.Stdin = os.Stdin
	return command.Run()
}

// findSingBox looks for sing-box next to this binary first (the release bundle
// ships it), then in PATH.
func findSingBox() (string, error) {
	name := "sing-box"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	var candidates []string
	if executable, err := os.Executable(); err == nil {
		dir := filepath.Dir(executable)
		candidates = append(candidates, filepath.Join(dir, name), filepath.Join(dir, "..", name))
	}
	if found, err := exec.LookPath(name); err == nil {
		candidates = append(candidates, found)
	}
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("sing-box not found: put sing-box next to this program or install it into PATH")
}
