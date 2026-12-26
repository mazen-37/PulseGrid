package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// profile is one saved router. A saved password is stored encrypted only,
// and the encrypted value never leaves the app in API responses.
type profile struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	ISP           string            `json:"isp"`
	Model         string            `json:"model"`
	Host          string            `json:"host"`
	Username      string            `json:"username"`
	ISPAccount    string            `json:"ispAccount"`
	Password      string            `json:"password,omitempty"`
	PasswordEnc   string            `json:"passwordEnc,omitempty"`
	SavedPassword bool              `json:"savedPassword"`
	PINSalt       string            `json:"pinSalt,omitempty"`
	PINHash       string            `json:"pinHash,omitempty"`
	PINSet        bool              `json:"pinSet"`
	WifiPasswords map[string]string `json:"wifiPasswords,omitempty"`
}

type modelInfo struct {
	Model     string `json:"model"`
	Host      string `json:"host"`
	Supported bool   `json:"supported"`
}

var models = []modelInfo{
	{Model: "Huawei HG8145V5", Host: "192.168.100.1", Supported: true},
	{Model: "Huawei EG8145V5", Host: "192.168.100.1", Supported: true},
	{Model: "Huawei HG8145X6", Host: "192.168.100.1", Supported: true},
	{Model: "Huawei HG8145X7", Host: "192.168.100.1", Supported: true},
	{Model: "Huawei EG8145X6", Host: "192.168.100.1", Supported: true},
	{Model: "Huawei HG8245H", Host: "192.168.100.1", Supported: true},
	{Model: "Huawei HG8245H5", Host: "192.168.100.1", Supported: true},
	{Model: "Huawei HG8247H", Host: "192.168.100.1", Supported: true},
	{Model: "Huawei HG8247H5", Host: "192.168.100.1", Supported: true},
	{Model: "Huawei HG8141A5", Host: "192.168.100.1", Supported: true},
	{Model: "Huawei EG8041V5", Host: "192.168.100.1", Supported: true},
	{Model: "Huawei EG8010H", Host: "192.168.100.1", Supported: true},
	{Model: "Huawei HG8546M", Host: "192.168.100.1", Supported: true},
	{Model: "Huawei HG8245W5", Host: "192.168.100.1", Supported: true},
	{Model: "Huawei EG8247W5", Host: "192.168.100.1", Supported: true},
	{Model: "Huawei HG8145C", Host: "192.168.100.1", Supported: true},
	{Model: "Huawei HG8240T5", Host: "192.168.100.1", Supported: true},
	{Model: "Huawei EG8143H5", Host: "192.168.100.1", Supported: true},
	{Model: "Huawei DG8045", Host: "192.168.1.1", Supported: false},
	{Model: "Huawei HG630", Host: "192.168.1.1", Supported: false},
	{Model: "Huawei HG633", Host: "192.168.1.1", Supported: false},
	{Model: "Huawei HG658", Host: "192.168.1.1", Supported: false},
	{Model: "ZTE ZXHN H188A", Host: "192.168.1.1", Supported: false},
	{Model: "ZTE ZXHN H168N", Host: "192.168.1.1", Supported: false},
	{Model: "ZTE ZXHN H108N", Host: "192.168.1.1", Supported: false},
	{Model: "ZTE ZXHN F660", Host: "192.168.1.1", Supported: false},
	{Model: "ZTE ZXHN F670L", Host: "192.168.1.1", Supported: false},
	{Model: "TP-Link Archer VR400", Host: "192.168.1.1", Supported: false},
	{Model: "TP-Link TD-W9970", Host: "192.168.1.1", Supported: false},
	{Model: "Nokia G-2425G-A", Host: "192.168.1.254", Supported: false},
	{Model: "Nokia G-140W-C", Host: "192.168.1.254", Supported: false},
	{Model: "FiberHome HG6145F", Host: "192.168.1.1", Supported: false},
}

// normalizeModel drops the brand word and case so a profile saved as
// "HG8145V5" still matches the catalog entry "Huawei HG8145V5".
func normalizeModel(model string) string {
	parts := strings.Fields(strings.ToLower(strings.TrimSpace(model)))
	if len(parts) > 1 {
		parts = parts[1:]
	}
	return strings.Join(parts, " ")
}

func modelSupported(model string) bool {
	for _, m := range models {
		if normalizeModel(m.Model) == normalizeModel(model) {
			return m.Supported
		}
	}
	return false
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9.-]+(?::\d+)?$`)

func (p *profile) validate() error {
	p.Name = strings.TrimSpace(p.Name)
	p.ISP = strings.TrimSpace(p.ISP)
	p.Model = strings.TrimSpace(p.Model)
	p.Host = strings.TrimSpace(p.Host)
	p.Username = strings.TrimSpace(p.Username)
	p.ISPAccount = strings.TrimSpace(p.ISPAccount)
	if p.Name == "" {
		return errors.New("اكتب اسم للراوتر عشان تعرفه")
	}
	if p.Model == "" {
		return errors.New("اختار موديل الراوتر")
	}
	if !hostRe.MatchString(p.Host) {
		return errors.New("عنوان الراوتر مش مظبوط")
	}
	if p.Username == "" {
		return errors.New("اكتب اسم مستخدم صفحة الراوتر")
	}
	return nil
}

type profileStore struct {
	mu       sync.Mutex
	path     string
	profiles []profile
}

func configDir() (string, error) {
	if override := os.Getenv("PULSEGRID_DATA_DIR"); override != "" {
		return override, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "PulseGrid"), nil
}

func openProfileStore() (*profileStore, error) {
	dir, err := configDir()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	store := &profileStore{path: filepath.Join(dir, "routers.json")}
	data, err := os.ReadFile(store.path)
	if errors.Is(err, os.ErrNotExist) {
		store.profiles = []profile{{
			ID: newID(), Name: "راوتر البيت", ISP: "WE",
			Model: "Huawei HG8145V5", Host: "192.168.100.1", Username: "admin",
		}}
		return store, store.saveLocked()
	}
	if err != nil {
		return nil, err
	}
	var saved struct {
		Profiles []profile `json:"profiles"`
	}
	if err := json.Unmarshal(data, &saved); err != nil {
		return nil, errors.New("ملف الراوترات المحفوظة مش مقروء")
	}
	store.profiles = saved.Profiles
	if store.profiles == nil {
		store.profiles = []profile{}
	}
	return store, nil
}

func newID() string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "router"
	}
	return hex.EncodeToString(buf)
}

func (s *profileStore) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(map[string]any{"profiles": s.profiles}, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *profileStore) list() []profile {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]profile, len(s.profiles))
	for i, item := range s.profiles {
		item.SavedPassword = item.PasswordEnc != ""
		item.PasswordEnc = ""
		item.PINSet = item.PINHash != ""
		item.PINSalt = ""
		item.PINHash = ""
		item.WifiPasswords = nil
		out[i] = item
	}
	return out
}

func (s *profileStore) get(id string) (profile, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.profiles {
		if p.ID == id {
			return p, true
		}
	}
	return profile{}, false
}

func (s *profileStore) upsert(p profile) (profile, error) {
	if err := p.validate(); err != nil {
		return profile{}, err
	}
	if p.Password != "" {
		sealed, err := encryptSecret(p.Password)
		if err != nil {
			return profile{}, err
		}
		p.PasswordEnc = sealed
	}
	p.Password = ""
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.ID == "" {
		p.ID = newID()
		s.profiles = append(s.profiles, p)
	} else {
		found := false
		for i := range s.profiles {
			if s.profiles[i].ID == p.ID {
				if p.PasswordEnc == "" {
					p.PasswordEnc = s.profiles[i].PasswordEnc
				}
				if p.PINHash == "" {
					p.PINSalt = s.profiles[i].PINSalt
					p.PINHash = s.profiles[i].PINHash
				}
				if p.WifiPasswords == nil {
					p.WifiPasswords = s.profiles[i].WifiPasswords
				}
				s.profiles[i] = p
				found = true
				break
			}
		}
		if !found {
			s.profiles = append(s.profiles, p)
		}
	}
	if err := s.saveLocked(); err != nil {
		return profile{}, errors.New("مش قادر أحفظ بيانات الراوتر على الجهاز")
	}
	p.SavedPassword = p.PasswordEnc != ""
	p.PasswordEnc = ""
	p.PINSet = p.PINHash != ""
	p.PINSalt = ""
	p.PINHash = ""
	p.WifiPasswords = nil
	return p, nil
}

func (s *profileStore) remove(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := []profile{}
	removed := false
	for _, p := range s.profiles {
		if p.ID == id {
			removed = true
			continue
		}
		kept = append(kept, p)
	}
	if !removed {
		return errors.New("الراوتر ده مش موجود")
	}
	s.profiles = kept
	if err := s.saveLocked(); err != nil {
		return errors.New("مش قادر أحفظ بيانات الراوتر على الجهاز")
	}
	return nil
}
