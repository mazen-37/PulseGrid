package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// version is bumped for every release; the app compares it with the latest
// GitHub release of Mazen's own repository to offer an in-place update.
const version = "0.11.10-beta"

const displayVersion = version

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

// canonicalPath is the one installed copy every shortcut should open.
func canonicalPath() string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		return ""
	}
	return filepath.Join(base, "PulseGrid", "PulseGrid.exe")
}

// exeVersion finds the newest beta version named inside another copy of
// the app. Updating only the running copy while a shortcut opened a
// different, older copy is what made Mazen update again every morning.
var exeVersionPattern = regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+-beta`)

func exeVersion(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	best := ""
	for _, found := range exeVersionPattern.FindAllString(string(data), -1) {
		if best == "" || newerVersion(found, best) {
			best = found
		}
	}
	return best
}

type launchAction int

const (
	launchStay launchAction = iota
	launchCopyThenRelaunch
	launchRelaunch
)

// decideLaunch keeps one canonical copy at the newest version seen: a
// newer loose copy (Downloads, a zip folder) refreshes the installed one,
// and any loose copy then hands over to the installed one.
func decideLaunch(self, canonical, canonicalVersion string) launchAction {
	if canonical == "" || strings.EqualFold(self, canonical) {
		return launchStay
	}
	if _, err := os.Stat(canonical); err != nil {
		return launchStay
	}
	if canonicalVersion == "" || newerVersion(version, canonicalVersion) {
		return launchCopyThenRelaunch
	}
	return launchRelaunch
}

// ensureCanonicalCopy runs before anything else on Windows. If this copy
// is not the installed one but an installed one exists, sync the newest
// version into it and open that instead, so no shortcut or old folder can
// bring back an old version.
func ensureCanonicalCopy() {
	if runtime.GOOS != "windows" || os.Getenv("PULSEGRID_RELAUNCHED") == "1" {
		return
	}
	self, err := os.Executable()
	if err != nil {
		return
	}
	canonical := canonicalPath()
	switch decideLaunch(self, canonical, exeVersion(canonical)) {
	case launchStay:
		return
	case launchCopyThenRelaunch:
		data, err := os.ReadFile(self)
		if err != nil || os.WriteFile(canonical, data, 0o755) != nil {
			return
		}
	}
	cmd := exec.Command(canonical)
	cmd.Env = append(os.Environ(), "PULSEGRID_RELAUNCHED=1")
	if cmd.Start() == nil {
		os.Exit(0)
	}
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

// latestRelease reads a tiny version.txt from the repository instead of
// the GitHub API: the unauthenticated API allows only 60 requests an hour
// per address, and hitting that limit is what made updates fail with a
// vague error. The download itself is a direct release link.
func latestRelease() (*releaseInfo, string, int64, error) {
	client := &http.Client{Timeout: 20 * time.Second}
	req, err := http.NewRequest(http.MethodGet,
		"https://raw.githubusercontent.com/"+updateRepo+"/main/version.txt", nil)
	if err != nil {
		return nil, "", 0, err
	}
	req.Header.Set("User-Agent", "PulseGrid")
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", 0, bilingualError{
			"مش قادر أوصل لصفحة التحديثات، اتأكد إن النت شغال وجرب تاني",
			"Could not reach the update page. Check your internet and try again"}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", 0, bilingualError{
			"صفحة التحديثات مش متاحة دلوقتي، جرب بعد شوية",
			"The update page is unavailable right now. Try again in a bit"}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	latest := strings.TrimSpace(string(data))
	if err != nil || latest == "" || strings.ContainsAny(latest, " /\\") {
		return nil, "", 0, bilingualError{
			"رد صفحة التحديثات مش مفهوم، جرب بعد شوية",
			"The update page sent an unreadable reply. Try again in a bit"}
	}
	url := "https://github.com/" + updateRepo + "/releases/download/v" + latest + "/PulseGrid.exe"
	return &releaseInfo{Tag: "v" + latest}, url, 0, nil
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
		writeError(w, bilingualError{"التحديث التلقائي شغال على نسخة ويندوز بس", "Automatic updates work on the Windows version only"})
		return
	}
	release, url, size, err := latestRelease()
	if err != nil {
		writeError(w, err)
		return
	}
	if !newerVersion(release.Tag, version) || url == "" {
		writeError(w, bilingualError{"انت على أحدث نسخة خلاص", "You are already on the latest version"})
		return
	}
	self, err := os.Executable()
	if err != nil {
		writeError(w, bilingualError{"مش قادر أعرف مكان البرنامج الحالي، شغله من مكانه الأصلي وجرب", "Could not find the current app location. Run it from its original place and try again"})
		return
	}
	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Get(url)
	if err != nil {
		writeError(w, bilingualError{"تحميل التحديث فشل، اتأكد إن النت شغال وجرب تاني", "Downloading the update failed. Check your internet and try again"})
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		writeError(w, bilingualError{"ملف التحديث مش متاح دلوقتي، جرب بعد شوية", "The update file is unavailable right now. Try again in a bit"})
		return
	}
	next := filepath.Join(filepath.Dir(self), "PulseGrid.new.exe")
	file, err := os.Create(next)
	if err != nil {
		writeError(w, bilingualError{"مش قادر أكتب ملف التحديث جنب البرنامج، انقل البرنامج لمجلد تقدر تكتب فيه أو ثبته من زر التثبيت وجرب", "Could not write the update next to the app. Move the app to a writable folder, or install it first, then try again"})
		return
	}
	written, err := io.Copy(file, io.LimitReader(resp.Body, 64<<20))
	file.Close()
	if err == nil && written > 1<<20 {
		head := make([]byte, 2)
		if f, ferr := os.Open(next); ferr == nil {
			_, _ = f.Read(head)
			f.Close()
		}
		if head[0] != 'M' || head[1] != 'Z' {
			err = errors.New("not an exe")
		}
	}
	if err != nil || written <= 1<<20 || (size > 0 && written != size) {
		_ = os.Remove(next)
		writeError(w, bilingualError{"التحديث نزل ناقص، جرب تاني", "The update downloaded incomplete. Try again"})
		return
	}
	script := filepath.Join(filepath.Dir(self), "pulsegrid-update.cmd")
	body := buildUpdateScript(next, self, canonicalPath())
	if err := os.WriteFile(script, []byte(body), 0o600); err != nil {
		writeError(w, bilingualError{"مش قادر أجهز خطوة استبدال البرنامج، جرب تاني", "Could not prepare the app replacement step. Try again"})
		return
	}
	if err := exec.Command("cmd", "/c", "start", "", "/min", script).Start(); err != nil {
		writeError(w, bilingualError{"مش قادر أشغل خطوة استبدال البرنامج، جرب تاني", "Could not start the app replacement step. Try again"})
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
	go func() {
		time.Sleep(600 * time.Millisecond)
		os.Exit(0)
	}()
}

// buildUpdateScript swaps in the downloaded copy, then syncs the same new
// version into the installed copy and refreshes the shortcuts, so opening
// the app from anywhere lands on the new version instead of an old copy.
func buildUpdateScript(next, self, canonical string) string {
	start := self
	sync := ""
	if canonical != "" && !strings.EqualFold(self, canonical) {
		start = canonical
		sync = fmt.Sprintf("if exist \"%s\" copy /y \"%s\" \"%s\" >nul 2>&1\r\n"+
			"powershell -NoProfile -Command \"$s=(New-Object -ComObject WScript.Shell).CreateShortcut(\\\"$env:USERPROFILE\\Desktop\\PulseGrid.lnk\\\");$s.TargetPath=\\\"%s\\\";$s.WorkingDirectory=\\\"%s\\\";$s.Save();$m=\\\"$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\\PulseGrid.lnk\\\";$s=(New-Object -ComObject WScript.Shell).CreateShortcut($m);$s.TargetPath=\\\"%s\\\";$s.WorkingDirectory=\\\"%s\\\";$s.Save()\" >nul 2>&1\r\n",
			canonical, self, canonical, canonical, filepath.Dir(canonical), canonical, filepath.Dir(canonical))
	}
	return fmt.Sprintf("@echo off\r\nset /a tries=0\r\n:retry\r\ntimeout /t 1 /nobreak >nul\r\nmove /y \"%s\" \"%s\" >nul 2>&1\r\nif not errorlevel 1 goto done\r\nset /a tries+=1\r\nif %%tries%% lss 15 goto retry\r\n:done\r\n%sset PULSEGRID_RELAUNCHED=1\r\nstart \"\" \"%s\"\r\ndel \"%%~f0\"\r\n",
		next, self, sync, start)
}

// install copies the program into the user's own app folder and puts a
// shortcut on the desktop and in the start menu, so it behaves like a
// normal installed app and updates replace that one copy.
func (a *app) install(w http.ResponseWriter, r *http.Request) {
	if runtime.GOOS != "windows" {
		writeError(w, bilingualError{"التثبيت شغال على نسخة ويندوز بس", "Install works on the Windows version only"})
		return
	}
	self, err := os.Executable()
	if err != nil {
		writeError(w, err)
		return
	}
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		writeError(w, bilingualError{"مش قادر أعرف مكان التثبيت على الجهاز ده", "Could not find where to install on this device"})
		return
	}
	dir := filepath.Join(base, "PulseGrid")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		writeError(w, err)
		return
	}
	target := filepath.Join(dir, "PulseGrid.exe")
	// Never let an older loose copy overwrite a newer installed one.
	if !strings.EqualFold(self, target) && !newerVersion(exeVersion(target), version) {
		data, err := os.ReadFile(self)
		if err != nil {
			writeError(w, err)
			return
		}
		if err := os.WriteFile(target, data, 0o755); err != nil {
			writeError(w, bilingualError{"مش قادر أنسخ البرنامج لمكان التثبيت، اقفل أي نسخة تانية شغالة وجرب", "Could not copy the app to the install folder. Close any other running copy and try again"})
			return
		}
	}
	shortcut := fmt.Sprintf(`$s=(New-Object -ComObject WScript.Shell).CreateShortcut("$env:USERPROFILE\Desktop\PulseGrid.lnk");$s.TargetPath="%s";$s.WorkingDirectory="%s";$s.Save();`+
		`$m="$env:APPDATA\Microsoft\Windows\Start Menu\Programs\PulseGrid.lnk";$s=(New-Object -ComObject WScript.Shell).CreateShortcut($m);$s.TargetPath="%s";$s.WorkingDirectory="%s";$s.Save()`,
		target, dir, target, dir)
	if err := exec.Command("powershell", "-NoProfile", "-Command", shortcut).Run(); err != nil {
		writeError(w, bilingualError{"البرنامج اتثبت بس الاختصار ما اتعملش", "Installed, but the shortcut could not be created"})
		return
	}
	writeJSON(w, map[string]string{"ok": "1", "path": target})
}
