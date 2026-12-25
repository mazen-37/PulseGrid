package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
)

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
	settings := loadSettings()
	for key, value := range incoming {
		if key == "theme" || key == "lang" || key == "notify" {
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
