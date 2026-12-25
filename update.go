package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// version is bumped for every release; the app compares it with the latest
// GitHub release of Mazen's own repository to offer an in-place update.
// The release tag keeps counting past the old 1.2.x builds so installs
// from before the beta numbering can still see the update, while the
// version shown in the app is the beta number.
const version = "1.2.9"

const displayVersion = "0.9.1-beta"

const updateRepo = "mazen-37/pulsegrid"

func newerVersion(latest, current string) bool {
	// Version numbering restarted below 1.0.0 for the beta line, so a beta
	// release is newer than the old 1.x builds, and a future 1.0.0 release
	// is newer than any beta.
	latestBeta := strings.Contains(latest, "-beta")
	currentBeta := strings.Contains(current, "-beta")
	if latestBeta && !currentBeta {
		return true
	}
	if currentBeta && !latestBeta {
		return true
	}
	parse := func(v string) []int {
		v = strings.Split(strings.TrimPrefix(strings.TrimSpace(v), "v"), "-")[0]
		parts := strings.Split(v, ".")
		nums := make([]int, 3)
		for i, part := range parts {
			if i > 2 {
				break
			}
			nums[i], _ = strconv.Atoi(part)
		}
		return nums
	}
	a, b := parse(latest), parse(current)
	for i := 0; i < 3; i++ {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

type releaseInfo struct {
	Tag         string `json:"tag_name"`
	PublishedAt string `json:"published_at"`
	Assets      []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
		Size int64  `json:"size"`
	} `json:"assets"`
}

func latestRelease() (*releaseInfo, string, int64, error) {
	client := &http.Client{Timeout: 20 * time.Second}
	// List releases instead of asking for "latest": GitHub picks the
	// highest version number there, which hid the beta line behind the
	// old 1.2.x builds. The newest published release is the update.
	req, err := http.NewRequest(http.MethodGet,
		"https://api.github.com/repos/"+updateRepo+"/releases?per_page=30", nil)
	if err != nil {
		return nil, "", 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "PulseGrid")
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", 0, errors.New("مش قادر أوصل لصفحة التحديثات، اتأكد من النت")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", 0, errors.New("صفحة التحديثات ردت بخطأ، جرب بعد شوية")
	}
	var releases []releaseInfo
	if err := json.NewDecoder(resp.Body).Decode(&releases); err != nil {
		return nil, "", 0, errors.New("رد صفحة التحديثات مش مفهوم")
	}
	var best *releaseInfo
	bestURL := ""
	var bestSize int64
	for i := range releases {
		for _, asset := range releases[i].Assets {
			if asset.Name != "PulseGrid.exe" {
				continue
			}
			if best == nil || releases[i].PublishedAt > best.PublishedAt {
				best = &releases[i]
				bestURL = asset.URL
				bestSize = asset.Size
			}
		}
	}
	if best == nil {
		return nil, "", 0, errors.New("صفحة التحديثات ردت بخطأ، جرب بعد شوية")
	}
	return best, bestURL, bestSize, nil
}

func shownVersion(tag string) string {
	if strings.TrimPrefix(tag, "v") == version {
		return displayVersion
	}
	return strings.TrimPrefix(tag, "v")
}

func (a *app) versionInfo(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]string{"version": displayVersion})
}

func (a *app) updateCheck(w http.ResponseWriter, r *http.Request) {
	release, url, _, err := latestRelease()
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, map[string]any{
		"current": displayVersion, "latest": shownVersion(release.Tag),
		"available": newerVersion(release.Tag, version) && url != "",
	})
}

// update downloads the new release beside the running program, then a
// small script waits for this process to exit, swaps the file, and starts
// the new version. No manual download or unzip for Mazen.
func (a *app) update(w http.ResponseWriter, r *http.Request) {
	if runtime.GOOS != "windows" {
		writeError(w, errors.New("التحديث التلقائي شغال على نسخة ويندوز بس"))
		return
	}
	release, url, size, err := latestRelease()
	if err != nil {
		writeError(w, err)
		return
	}
	if !newerVersion(release.Tag, version) || url == "" {
		writeError(w, errors.New("انت على أحدث نسخة خلاص"))
		return
	}
	self, err := os.Executable()
	if err != nil {
		writeError(w, err)
		return
	}
	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Get(url)
	if err != nil {
		writeError(w, errors.New("تحميل التحديث فشل، اتأكد من النت"))
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		writeError(w, errors.New("تحميل التحديث فشل"))
		return
	}
	next := filepath.Join(filepath.Dir(self), "PulseGrid.new.exe")
	file, err := os.Create(next)
	if err != nil {
		writeError(w, err)
		return
	}
	written, err := io.Copy(file, io.LimitReader(resp.Body, 64<<20))
	file.Close()
	if err != nil || (size > 0 && written != size) {
		_ = os.Remove(next)
		writeError(w, errors.New("التحديث نزل ناقص، جرب تاني"))
		return
	}
	script := filepath.Join(filepath.Dir(self), "pulsegrid-update.cmd")
	body := fmt.Sprintf("@echo off\r\ntimeout /t 2 /nobreak >nul\r\nmove /y \"%s\" \"%s\" >nul\r\nstart \"\" \"%s\"\r\ndel \"%%~f0\"\r\n",
		next, self, self)
	if err := os.WriteFile(script, []byte(body), 0o600); err != nil {
		writeError(w, err)
		return
	}
	if err := exec.Command("cmd", "/c", "start", "", "/min", script).Start(); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
	go func() {
		time.Sleep(600 * time.Millisecond)
		os.Exit(0)
	}()
}

// install copies the program into the user's own app folder and puts a
// shortcut on the desktop and in the start menu, so it behaves like a
// normal installed app and updates replace that one copy.
func (a *app) install(w http.ResponseWriter, r *http.Request) {
	if runtime.GOOS != "windows" {
		writeError(w, errors.New("التثبيت شغال على نسخة ويندوز بس"))
		return
	}
	self, err := os.Executable()
	if err != nil {
		writeError(w, err)
		return
	}
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		writeError(w, errors.New("مش قادر أعرف مكان التثبيت على الجهاز ده"))
		return
	}
	dir := filepath.Join(base, "PulseGrid")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		writeError(w, err)
		return
	}
	target := filepath.Join(dir, "PulseGrid.exe")
	if !strings.EqualFold(self, target) {
		data, err := os.ReadFile(self)
		if err != nil {
			writeError(w, err)
			return
		}
		if err := os.WriteFile(target, data, 0o755); err != nil {
			writeError(w, errors.New("مش قادر أنسخ البرنامج لمكان التثبيت، اقفل أي نسخة تانية شغالة وجرب"))
			return
		}
	}
	shortcut := fmt.Sprintf(`$s=(New-Object -ComObject WScript.Shell).CreateShortcut("$env:USERPROFILE\Desktop\PulseGrid.lnk");$s.TargetPath="%s";$s.WorkingDirectory="%s";$s.Save();`+
		`$m="$env:APPDATA\Microsoft\Windows\Start Menu\Programs\PulseGrid.lnk";$s=(New-Object -ComObject WScript.Shell).CreateShortcut($m);$s.TargetPath="%s";$s.WorkingDirectory="%s";$s.Save()`,
		target, dir, target, dir)
	if err := exec.Command("powershell", "-NoProfile", "-Command", shortcut).Run(); err != nil {
		writeError(w, errors.New("البرنامج اتثبت بس الاختصار ما اتعملش"))
		return
	}
	writeJSON(w, map[string]string{"ok": "1", "path": target})
}
