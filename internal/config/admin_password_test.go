package config_test

import (
	"os"
	"testing"

	"LCM/internal/config"
)

// Das Anfangspasswort wird geleert, alles andere bleibt - auch in anderer
// Schreibweise des Schlüssels, denn gelesen wird er auch so.
func TestClearAdminPassword(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{
			name: "gesetzt",
			in:   "{\n  \"zeta\": 1,\n  \"admin_initial_password\": \"geheim\",\n  \"port\": 9310\n}",
			want: "{\n  \"zeta\": 1,\n  \"admin_initial_password\": \"\",\n  \"port\": 9310\n}",
		},
		{
			name: "andere Schreibweise",
			in:   "{\n  \"Admin_Initial_Password\": \"geheim\"\n}",
			want: "{\n  \"Admin_Initial_Password\": \"\"\n}",
		},
		{name: "schon leer", in: `{"admin_initial_password":""}`, want: `{"admin_initial_password":""}`},
		{name: "ohne Schlüssel", in: `{"port":9310}`, want: `{"port":9310}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeConfig(t, tt.in, 0o640)
			if err := config.ClearAdminPassword(path); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Errorf("Datei:\n%s\nerwartet:\n%s", got, tt.want)
			}
			if info, _ := os.Stat(path); info.Mode().Perm() != 0o640 {
				t.Errorf("Rechte = %v, erwartet 0640", info.Mode().Perm())
			}
		})
	}
}
