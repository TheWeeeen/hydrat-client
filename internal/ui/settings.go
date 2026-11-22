package ui

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/TheWeeeen/hydrat-client/internal/platform"
	"github.com/TheWeeeen/hydrat-client/internal/profile"
)

const maxProfile = 128 << 10

type settings struct {
	Path         string `json:"path"`
	Name         string `json:"name"`
	Mode         string `json:"mode"`
	ModeExplicit bool   `json:"modeExplicit,omitempty"`
	LAN          bool   `json:"lan,omitempty"`
	Imported     bool   `json:"imported,omitempty"`
}

func loadSettings(dir string) (settings, error) {
	value := settings{Mode: "tun"}
	body, err := os.ReadFile(filepath.Join(dir, "settings.json"))
	if errors.Is(err, os.ErrNotExist) {
		return value, nil
	}
	if err != nil {
		return value, err
	}
	if err := json.Unmarshal(body, &value); err != nil {
		return settings{Mode: "tun"}, err
	}
	if value.Mode != "tun" && (value.Mode != "socks" || !value.ModeExplicit) {
		value.Mode = "tun"
	}
	return value, nil
}

func (a *app) saveSettings(value settings) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if err := platform.WritePrivateFile(filepath.Join(a.dir, "settings.json"), raw); err != nil {
		return err
	}
	a.settings = value
	return nil
}

func inspectProfile(path string) (profile.Profile, error) {
	if !strings.EqualFold(filepath.Ext(path), ".conf") {
		return profile.Profile{}, errors.New("выберите файл с расширением .conf")
	}
	info, err := os.Stat(path)
	if err != nil {
		return profile.Profile{}, fmt.Errorf("файл профиля недоступен: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxProfile {
		return profile.Profile{}, errors.New("нужен обычный файл .conf размером до 128 КиБ")
	}
	file, err := os.Open(path)
	if err != nil {
		return profile.Profile{}, err
	}
	defer file.Close()
	body, err := io.ReadAll(io.LimitReader(file, maxProfile+1))
	if err != nil {
		return profile.Profile{}, err
	}
	return validateProfile(body)
}

func validateProfile(body []byte) (profile.Profile, error) {
	if len(body) > maxProfile {
		return profile.Profile{}, errors.New("размер профиля превышает 128 КиБ")
	}
	p, err := profile.Parse(body)
	if err != nil {
		if strings.Contains(err.Error(), "PresharedKey") {
			return p, errors.New("PresharedKey не поддерживается. Возьмите в панели профиль без этого поля")
		}
		return p, fmt.Errorf("проверьте профиль из панели Hydrat: %w", err)
	}
	return p, p.Validate()
}
