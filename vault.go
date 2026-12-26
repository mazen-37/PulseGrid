package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Saved router passwords are encrypted before they touch the disk. On
// Windows the key belongs to Mazen's own Windows account (DPAPI), so the
// file is useless on another machine or account. Elsewhere a local key
// file with owner-only permissions feeds AES-GCM.

func localKey() ([]byte, error) {
	dir, err := configDir()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "vault.key")
	data, err := os.ReadFile(path)
	if err == nil && len(data) == 32 {
		return data, nil
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, key, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func encryptSecret(plain string) (string, error) {
	if runtime.GOOS == "windows" {
		sealed, err := dpapi(true, []byte(plain))
		if err != nil {
			return "", errors.New("مش قادر أشفر كلمة السر على الجهاز ده")
		}
		return "dpapi:" + base64.StdEncoding.EncodeToString(sealed), nil
	}
	key, err := localKey()
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plain), nil)
	return "aes:" + base64.StdEncoding.EncodeToString(sealed), nil
}

func decryptSecret(stored string) (string, error) {
	kind, encoded, ok := strings.Cut(stored, ":")
	if !ok {
		return "", errors.New("كلمة السر المحفوظة مش مقروءة")
	}
	sealed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", errors.New("كلمة السر المحفوظة مش مقروءة")
	}
	if kind == "dpapi" {
		if runtime.GOOS != "windows" {
			return "", errors.New("كلمة السر دي محفوظة على جهاز ويندوز تاني")
		}
		plain, err := dpapi(false, sealed)
		if err != nil {
			return "", errors.New("مش قادر أفتح كلمة السر المحفوظة على الحساب ده")
		}
		return string(plain), nil
	}
	key, err := localKey()
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(sealed) < gcm.NonceSize() {
		return "", errors.New("كلمة السر المحفوظة مش مقروءة")
	}
	plain, err := gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], nil)
	if err != nil {
		return "", errors.New("مش قادر أفتح كلمة السر المحفوظة")
	}
	return string(plain), nil
}

// App PIN lock. Only a salted hash is stored; the app starts locked when
// a PIN exists and stays unlocked for that run after a correct entry.

type pinRecord struct {
	Salt string `json:"salt"`
	Hash string `json:"hash"`
}

func pinPath() (string, error) {
	dir, err := configDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "pin.json"), nil
}

func loadPIN() (*pinRecord, error) {
	path, err := pinPath()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var record pinRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return nil, errors.New("ملف الرقم السري مش مقروء")
	}
	return &record, nil
}

func hashPIN(salt, pin string) string {
	sum := sha256.Sum256([]byte(salt + ":" + pin))
	return hex.EncodeToString(sum[:])
}

func (a *app) pinStatus(w http.ResponseWriter, r *http.Request) {
	record, err := loadPIN()
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"set": record != nil, "unlocked": record == nil || a.unlocked})
}

func (a *app) pinUnlock(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PIN string `json:"pin"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	record, err := loadPIN()
	if err != nil {
		writeError(w, err)
		return
	}
	if record == nil {
		a.unlocked = true
		writeJSON(w, map[string]bool{"ok": true})
		return
	}
	if subtle.ConstantTimeCompare([]byte(hashPIN(record.Salt, body.PIN)), []byte(record.Hash)) != 1 {
		writeError(w, bilingualError{"الرقم السري غلط، جرب تاني", "Wrong PIN. Try again"})
		return
	}
	a.unlocked = true
	writeJSON(w, map[string]bool{"ok": true})
}

func (a *app) pinSet(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Current string `json:"current"`
		PIN     string `json:"pin"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, err)
		return
	}
	record, err := loadPIN()
	if err != nil {
		writeError(w, err)
		return
	}
	if record != nil && hashPIN(record.Salt, body.Current) != record.Hash {
		writeError(w, bilingualError{"الرقم السري الحالي غلط، جرب تاني", "The current PIN is wrong. Try again"})
		return
	}
	path, err := pinPath()
	if err != nil {
		writeError(w, err)
		return
	}
	if body.PIN == "" {
		_ = os.Remove(path)
		a.unlocked = true
		writeJSON(w, map[string]bool{"ok": true})
		return
	}
	if len(body.PIN) < 4 || len(body.PIN) > 12 {
		writeError(w, errors.New("الرقم السري لازم يكون من 4 لحد 12 رقم أو حرف"))
		return
	}
	saltBytes := make([]byte, 16)
	if _, err := rand.Read(saltBytes); err != nil {
		writeError(w, err)
		return
	}
	salt := hex.EncodeToString(saltBytes)
	if dir, err := configDir(); err == nil {
		_ = os.MkdirAll(dir, 0o700)
	}
	data, _ := json.Marshal(pinRecord{Salt: salt, Hash: hashPIN(salt, body.PIN)})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		writeError(w, errors.New("مش قادر أحفظ الرقم السري"))
		return
	}
	a.unlocked = true
	writeJSON(w, map[string]bool{"ok": true})
}
