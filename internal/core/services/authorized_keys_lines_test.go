package services

import (
	"encoding/base64"
	"strings"
	"testing"

	"LCM/internal/core/domain"
)

// TestMehrzeiligeSchluesselWerdenNichtVerteilt: Ein früher gespeicherter
// Schlüssel aus mehreren Zeilen schriebe sonst Zeilen außerhalb des
// verwalteten Blocks, die LCM nie mehr zurücknimmt.
func TestMehrzeiligeSchluesselWerdenNichtVerteilt(t *testing.T) {
	user := &domain.LinuxUser{Username: "max", Shell: "/bin/sh", Active: true, SSHKeys: []domain.LinuxUserSSHKey{
		{PublicKey: "ssh-ed25519 AAAAgut max\n"},
		{PublicKey: "ssh-ed25519 AAAAeins\n" + managedEnd + "\nssh-ed25519 AAAAfremd"},
	}}
	full, _ := provisionScript(user, "", profileEffect{})
	helper, _ := helperUserEnsureCmd(user, "", profileEffect{})
	var decoded strings.Builder
	for _, word := range strings.FieldsFunc(helper, func(r rune) bool { return strings.ContainsRune(" '\n", r) }) {
		if plain, err := base64.StdEncoding.DecodeString(word); err == nil {
			decoded.Write(plain)
		}
	}
	for mode, script := range map[string]string{"voll": full, "helper": decoded.String()} {
		if !strings.Contains(script, "AAAAgut") {
			t.Errorf("%s: gültiger schlüssel fehlt", mode)
		}
		if strings.Contains(script, "AAAAeins") || strings.Contains(script, "AAAAfremd") {
			t.Errorf("%s: mehrzeiliger schlüssel wird verteilt", mode)
		}
	}
}
