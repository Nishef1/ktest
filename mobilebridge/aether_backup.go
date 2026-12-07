package mobilebridge

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/Nishef1/ktest/internal/aether"
)

// Android saves only encrypted backup bytes into a document the user picks.
// WARP private identities are never copied to shared files, clipboard or
// logcat in plaintext. Android removes app-private keys on full uninstall,
// so restoring a user-exported encrypted backup is an explicit action.
func ExportAetherIdentityBackup(privateDir, password string) (string, error) {
	if !filepath.IsAbs(privateDir) {
		return "", errors.New("Android identity backup requires an app-private absolute path")
	}
	release, err := beginManualIdentityWork()
	if err != nil {
		return "", err
	}
	defer release()
	target := filepath.Join(privateDir, "aether")
	if _, err := aether.MigrateIdentityFiles(target, filepath.Join(privateDir, "automatic-exits")); err != nil {
		return "", err
	}
	data, err := aether.BackupIdentityBundle(target, password)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(data), nil
}

func ImportAetherIdentityBackup(privateDir, password, encoded string) (string, error) {
	if !filepath.IsAbs(privateDir) {
		return "", errors.New("Android identity restore requires an app-private absolute path")
	}
	release, err := beginManualIdentityWork()
	if err != nil {
		return "", err
	}
	defer release()
	target := filepath.Join(privateDir, "aether")
	if _, err := aether.MigrateIdentityFiles(target, filepath.Join(privateDir, "automatic-exits")); err != nil {
		return "", err
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", errors.New("backup document is not correctly encoded")
	}
	added, err := aether.RestoreIdentityBundle(target, password, data)
	if err != nil {
		return "", err
	}
	raw, _ := json.Marshal(struct {
		Imported []string `json:"imported"`
	}{Imported: added})
	return string(raw), nil
}

// AetherIdentityStatus reads only validity flags, never credential contents.
func AetherIdentityStatus(privateDir string) string {
	target := filepath.Join(privateDir, "aether")
	if filepath.IsAbs(privateDir) {
		// A settings visit should recognize an already-issued identity from
		// the previous Balanced/Fast layout before offering a new one.
		// Status reads must not mutate identity files during an active operation.
		if release, err := beginManualIdentityWork(); err == nil {
			_, _ = aether.MigrateIdentityFiles(target, filepath.Join(privateDir, "automatic-exits"))
			release()
		}
	}
	count := 0
	masqueReady, wireguardReady := false, false
	var warnings []string
	for name, protocol := range aether.IdentityFiles {
		err := aether.CheckIdentity(filepath.Join(target, name), protocol)
		if err == nil {
			count++
			if name == "masque.toml" {
				masqueReady = true
			}
			if name == "wg.toml" {
				wireguardReady = true
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			warnings = append(warnings, name)
		}
	}
	raw, _ := json.Marshal(struct {
		Valid            int      `json:"valid"`
		MASQUEReady      bool     `json:"masque_ready"`
		WireGuardReady   bool     `json:"wireguard_ready"`
		Invalid          []string `json:"invalid"`
		PrivateDirectory string   `json:"private_directory"`
	}{Valid: count, MASQUEReady: masqueReady, WireGuardReady: wireguardReady, Invalid: warnings, PrivateDirectory: target})
	return string(raw)
}
