package ui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TheWeeeen/hydrat-client/internal/engine"
	"github.com/TheWeeeen/hydrat-client/internal/platform"
	"github.com/TheWeeeen/hydrat-client/internal/profile"
)

//go:embed index.html
var indexHTML []byte

type connectionEngine interface {
	Status() engine.Status
	Start(profile.Profile, string, int) error
	Stop() error
}

type app struct {
	mu           sync.Mutex
	dir          string
	engine       connectionEngine
	settings     settings
	profile      profile.Profile
	profileError string
	port         int
	host, token  string
	signalExit   func()
	exiting      bool
	admin        bool
	before       string
	after        string
	generation   uint64
	ctx          context.Context
	cancelIP     context.CancelFunc
	lan          engine.LANCredentials
	lanHosts     []string
}

type view struct {
	engine.Status
	Mode           string   `json:"mode"`
	Name           string   `json:"name"`
	Gateway        string   `json:"gateway"`
	Ready          bool     `json:"ready"`
	ProfileError   string   `json:"profileError"`
	Proxy          string   `json:"proxy"`
	Elevation      bool     `json:"elevation"`
	NeedsPrivilege bool     `json:"needsPrivilege"`
	LAN            bool     `json:"lan"`
	LANHosts       []string `json:"lanHosts"`
	Username       string   `json:"username"`
	Password       string   `json:"password"`
	PrivilegeHint  string   `json:"privilegeHint"`
	IPBefore       string   `json:"ipBefore"`
	IPAfter        string   `json:"ipAfter"`
}

func (a *app) refreshProfile() {
	a.profile = profile.Profile{}
	a.profileError = ""
	if a.settings.Path == "" {
		return
	}
	p, err := inspectProfile(a.settings.Path)
	if err != nil {
		a.profileError = err.Error()
		return
	}
	a.profile = p
}

func (a *app) snapshot() view {
	status := a.engine.Status()
	hint := platform.ManualElevation
	if platform.CanElevate {
		hint = platform.PrivilegeHint
	}
	v := view{
		Status: status, Mode: a.settings.Mode, Name: a.settings.Name,
		Gateway: a.profile.Endpoint, Ready: a.profile.Endpoint != "",
		ProfileError: a.profileError, Proxy: net.JoinHostPort("127.0.0.1", strconv.Itoa(a.port)),
		Elevation: platform.CanElevate, NeedsPrivilege: a.settings.Mode == "tun" && !a.admin,
		IPBefore: a.before, IPAfter: a.after, LAN: a.settings.LAN, PrivilegeHint: hint,
	}
	if status.State == engine.Running && a.settings.LAN {
		v.LANHosts, v.Username, v.Password = a.lanHosts, a.lan.Username, a.lan.Password
	}
	return v
}

func (a *app) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(indexHTML)
	})
	mux.HandleFunc("GET /api/status", a.api(func(_ *http.Request) error { return nil }))
	mux.HandleFunc("POST /api/profile", a.api(a.setProfile))
	mux.HandleFunc("POST /api/mode", a.api(a.setMode))
	mux.HandleFunc("POST /api/lan", a.api(a.setLAN))
	mux.HandleFunc("POST /api/connect", a.api(a.connect))
	mux.HandleFunc("POST /api/ip", a.api(func(r *http.Request) error {
		a.lookupIP(r.Context(), a.engine.Status().State)
		return nil
	}))
	mux.HandleFunc("POST /api/disconnect", a.api(func(_ *http.Request) error {
		return a.disconnect()
	}))
	mux.HandleFunc("POST /api/elevate", a.api(a.elevate))
	mux.HandleFunc("POST /api/exit", a.api(func(_ *http.Request) error {
		if err := a.disconnect(); err != nil {
			return err
		}
		a.exiting = true
		a.signalExit()
		return nil
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		peer, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil || peer != "127.0.0.1" || r.Host != a.host {
			http.Error(w, "Доступ только с этого компьютера", http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			origin := r.Header.Get("Origin")
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Hydrat-Token")), []byte(a.token)) != 1 ||
				(origin != "" && origin != "http://"+a.host) {
				http.Error(w, "Откройте Hydrat по ссылке из приложения", http.StatusForbidden)
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, 2*maxProfile)
		mux.ServeHTTP(w, r)
	})
}

func (a *app) api(action func(*http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if a.exiting && r.Method != http.MethodGet {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": "Приложение завершает работу"})
			return
		}
		if err := action(r); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(a.snapshot())
	}
}

func (a *app) checkIdle() error {
	switch a.engine.Status().State {
	case engine.Starting, engine.Running, engine.Stopping:
		return errors.New("сначала отключите Hydrat")
	default:
		return nil
	}
}

func (a *app) setProfile(r *http.Request) error {
	if err := a.checkIdle(); err != nil {
		return err
	}
	var input struct{ Path, Name, Contents string }
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		return errors.New("не удалось прочитать данные профиля")
	}
	next := a.settings
	next.Imported = false
	var p profile.Profile
	var err error
	if input.Path != "" {
		next.Path, err = filepath.Abs(strings.TrimSpace(input.Path))
		if err != nil {
			return err
		}
		next.Name = filepath.Base(next.Path)
		p, err = inspectProfile(next.Path)
		if err != nil {
			return err
		}
	} else {
		next.Name = filepath.Base(input.Name)
		if !strings.EqualFold(filepath.Ext(next.Name), ".conf") {
			return errors.New("выберите файл с расширением .conf")
		}
		p, err = validateProfile([]byte(input.Contents))
		if err != nil {
			return err
		}
		file, err := os.CreateTemp(a.dir, "import-*.conf")
		if err != nil {
			return err
		}
		next.Path = file.Name()
		next.Imported = true
		_, err = io.WriteString(file, input.Contents)
		if err := errors.Join(err, platform.TransferOwnership(file, a.dir), file.Close()); err != nil {
			_ = os.Remove(next.Path)
			return err
		}
	}
	old := a.settings
	oldPath := old.Path
	if next.Path == oldPath {
		next.Imported = old.Imported
	}
	if err := a.saveSettings(next); err != nil {
		if input.Path == "" {
			_ = os.Remove(next.Path)
		}
		return fmt.Errorf("не удалось сохранить профиль: %w", err)
	}
	if old.Imported && oldPath != next.Path && filepath.Dir(oldPath) == a.dir &&
		strings.HasPrefix(filepath.Base(oldPath), "import-") && filepath.Ext(oldPath) == ".conf" {
		_ = os.Remove(oldPath)
	}
	a.profile, a.profileError = p, ""
	return nil
}

func (a *app) setMode(r *http.Request) error {
	if err := a.checkIdle(); err != nil {
		return err
	}
	var input struct{ Mode string }
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil || (input.Mode != "tun" && input.Mode != "socks") {
		return errors.New("выберите режим подключения")
	}
	next := a.settings
	next.Mode, next.ModeExplicit = input.Mode, true
	if err := a.saveSettings(next); err != nil {
		return fmt.Errorf("не удалось сохранить режим: %w", err)
	}
	return nil
}

func (a *app) setLAN(r *http.Request) error {
	if err := a.checkIdle(); err != nil {
		return err
	}
	var input struct{ Enabled *bool }
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input.Enabled == nil {
		return errors.New("укажите, разрешён ли доступ другим устройствам")
	}
	next := a.settings
	next.LAN = *input.Enabled
	return a.saveSettings(next)
}

func (a *app) connect(r *http.Request) error {
	if err := a.checkIdle(); err != nil {
		return err
	}
	a.refreshProfile()
	if a.profileError != "" {
		return errors.New(a.profileError)
	}
	if a.profile.Endpoint == "" {
		return errors.New("сначала добавьте профиль из панели Hydrat")
	}
	if a.settings.Mode == "tun" && !a.admin {
		return a.requestElevation(true)
	}
	return a.startConnection(r.Context())
}

func (a *app) startConnection(ctx context.Context) error {
	a.lan, a.lanHosts = engine.LANCredentials{}, nil
	var networks []string
	if a.settings.Mode == "socks" || a.settings.LAN {
		port, err := availableProxyPort(a.port, a.settings.LAN)
		if err != nil {
			return fmt.Errorf("не удалось выбрать порт прокси: %w", err)
		}
		a.port = port
	}
	if a.settings.LAN {
		var secret [24]byte
		if _, err := rand.Read(secret[:]); err != nil {
			return err
		}
		a.lan = engine.LANCredentials{Username: hex.EncodeToString(secret[:6]), Password: hex.EncodeToString(secret[6:])}
		a.lanHosts, networks = lanAddresses(a.port)
	}

	// Capture the direct address before changing system routes.
	if a.before == "" {
		baseline, cancel := context.WithTimeout(ctx, 2*time.Second)
		a.before = displayIP(baseline, "")
		cancel()
	}
	a.after = ""
	a.generation++
	var err error
	if a.settings.LAN {
		lanEngine, ok := a.engine.(interface {
			StartWithLAN(profile.Profile, string, int, engine.LANCredentials, []string) error
		})
		if !ok {
			return errors.New("доступ другим устройствам недоступен")
		}
		err = lanEngine.StartWithLAN(a.profile, a.settings.Mode, a.port, a.lan, networks)
	} else {
		err = a.engine.Start(a.profile, a.settings.Mode, a.port)
	}
	if err == nil && a.ctx != nil {
		if a.cancelIP != nil {
			a.cancelIP()
		}
		ipContext, cancel := context.WithCancel(a.ctx)
		a.cancelIP = cancel
		go a.checkConnectionIP(ipContext, a.generation)
	}
	return err
}

func lanAddresses(port int) (hosts, networks []string) {
	interfaces, _ := net.Interfaces()
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		addresses, _ := iface.Addrs()
		for _, address := range addresses {
			network, ok := address.(*net.IPNet)
			if ok && network.IP.To4() != nil && network.IP.IsGlobalUnicast() {
				hosts = append(hosts, net.JoinHostPort(network.IP.String(), strconv.Itoa(port)))
				if prefix, _ := network.Mask.Size(); prefix > 0 {
					subnet := net.IPNet{IP: network.IP.Mask(network.Mask), Mask: network.Mask}
					networks = append(networks, subnet.String())
				}
			}
		}
	}
	return hosts, networks
}

func (a *app) exitProxy() string {
	if a.settings.Mode != "socks" {
		return ""
	}
	proxy := url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(a.port))}
	if a.settings.LAN {
		proxy.User = url.UserPassword(a.lan.Username, a.lan.Password)
	}
	return proxy.String()
}

func (a *app) disconnect() error {
	a.generation++
	if a.cancelIP != nil {
		a.cancelIP()
	}
	a.after = ""
	return a.engine.Stop()
}

func (a *app) elevate(_ *http.Request) error {
	return a.requestElevation(false)
}

func (a *app) requestElevation(connect bool) error {
	if err := a.checkIdle(); err != nil {
		return err
	}
	if !platform.CanElevate {
		return errors.New(platform.ManualElevation)
	}
	if a.admin || a.settings.Mode != "tun" {
		return errors.New("повышение прав сейчас недоступно")
	}
	if err := platform.Relaunch(a.host, a.dir, connect); err != nil {
		return fmt.Errorf("повышение прав не выполнено: %w", err)
	}
	a.exiting = true
	a.signalExit()
	return nil
}
