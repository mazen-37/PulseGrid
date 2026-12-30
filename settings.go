package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sync"
)

// Settings saves merge into one file. Without a lock, two saves at the
// same moment (the theme choice and the device radar, say) each load the
// old file and the later write drops the earlier key, so a choice the
// user made quietly vanished after closing the app.
var settingsMu sync.Mutex

// Interface settings live in the app itself, not the browser, because the
// local address changes every run and the browser forgets its storage.
func settingsPath() (string, error) {
	dir, err := configDir()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return filepath.Join(dir, "settings.json"), nil
}

func loadSettings() map[string]string {
	settings := map[string]string{}
	path, err := settingsPath()
	if err != nil {
		return settings
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return settings
	}
	_ = json.Unmarshal(data, &settings)
	return settings
}

func (a *app) settings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, loadSettings())
		return
	}
	var incoming map[string]string
	if err := json.NewDecoder(r.Body).Decode(&incoming); err != nil {
		writeError(w, err)
		return
	}
	settingsMu.Lock()
	defer settingsMu.Unlock()
	settings := loadSettings()
	for key, value := range incoming {
		if len(value) > 512*1024 {
			continue
		}
		if key == "theme" || key == "lang" || key == "notify" || key == "seenVersion" || validChoiceKey(key) {
			settings[key] = value
		}
	}
	path, err := settingsPath()
	if err != nil {
		writeError(w, err)
		return
	}
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		writeError(w, err)
		return
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, settings)
}

// Choice keys are the interface stores saved in the app: schedules, aliases,
// parental rules, usage log and the like, all under a pulsegrid- prefix.
func validChoiceKey(key string) bool {
	if len(key) < 11 || len(key) > 64 || key[:10] != "pulsegrid-" {
		return false
	}
	for _, c := range key[10:] {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}
