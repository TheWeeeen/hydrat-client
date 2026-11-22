package ui

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/TheWeeeen/hydrat-client/internal/engine"
)

func (a *app) checkConnectionIP(ctx context.Context, generation uint64) {
	ready := time.NewTicker(100 * time.Millisecond)
	defer ready.Stop()
	for {
		a.mu.Lock()
		state := a.engine.Status().State
		current := generation == a.generation
		proxy := a.exitProxy()
		a.mu.Unlock()
		if !current || ctx.Err() != nil {
			return
		}
		if state == engine.Running {
			ready.Stop()
			followUp := time.NewTimer(10 * time.Second)
			defer followUp.Stop()
			a.updateExitIP(ctx, generation, proxy)
			select {
			case <-ctx.Done():
			case <-followUp.C:
				a.mu.Lock()
				running := generation == a.generation && a.engine.Status().State == engine.Running
				a.mu.Unlock()
				if running {
					a.updateExitIP(ctx, generation, proxy)
				}
			}
			return
		}
		if state != engine.Starting {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ready.C:
		}
	}
}

func (a *app) updateExitIP(ctx context.Context, generation uint64, proxy string) {
	ip := displayIP(ctx, proxy)
	a.mu.Lock()
	defer a.mu.Unlock()
	if ctx.Err() == nil && generation == a.generation && a.engine.Status().State == engine.Running {
		a.after = ip
	}
}

// lookupIP handles an explicit user request with a.mu held.
func (a *app) lookupIP(ctx context.Context, state engine.State) {
	switch state {
	case engine.Running:
		a.after = displayIP(ctx, a.exitProxy())
	case engine.Idle, engine.Failed:
		a.before = displayIP(ctx, "")
	}
}

func displayIP(ctx context.Context, proxy string) string {
	ip, err := publicIP(ctx, proxy)
	if err != nil {
		return "Недоступен"
	}
	return ip
}

func publicIP(ctx context.Context, proxy string) (string, error) {
	transport := &http.Transport{DisableKeepAlives: true}
	if proxy != "" {
		address, err := url.Parse(proxy)
		if err != nil {
			return "", err
		}
		transport.Proxy = http.ProxyURL(address)
	}
	client := &http.Client{
		Transport: transport, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.ipify.org", nil)
	if err != nil {
		return "", err
	}
	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 128))
	if err != nil {
		return "", err
	}
	ip := net.ParseIP(strings.TrimSpace(string(body)))
	if res.StatusCode != http.StatusOK || ip == nil {
		return "", fmt.Errorf("не удалось определить внешний IP")
	}
	return ip.String(), nil
}
