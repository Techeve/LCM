package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"LCM/internal/config"
)

// Nach dem Anlegen des ersten Administrators steht sein Passwort nicht mehr in
// der config.json; eine Demo, die neu anlegt, behält es.
func TestAnfangspasswortWirdEntfernt(t *testing.T) {
	tests := []struct {
		name string
		demo bool
		kept bool
	}{
		{name: "regulär"},
		{name: "Demo", demo: true, kept: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(`{"admin_initial_password":"nur-fuer-den-start"}`), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg := &config.Config{AdminInitialPassword: "nur-fuer-den-start", DemoMode: tt.demo}

			forgetAdminPassword(cfg, path)

			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if kept := strings.Contains(string(data), "nur-fuer-den-start"); kept != tt.kept {
				t.Errorf("Passwort in der Datei = %v: %s", kept, data)
			}
		})
	}
}
