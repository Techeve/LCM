package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

const adminPasswordKey = "admin_initial_password"

// emptyString ist der JSON-Wert eines geleerten Textfelds.
var emptyString = json.RawMessage(`""`)

// WithoutAdminPassword liefert den Inhalt einer config.json mit geleertem
// Anfangspasswort. Steht keines darin, kommt der Inhalt unverändert zurück.
func WithoutAdminPassword(data []byte) ([]byte, error) {
	members, err := readMembers(data)
	if err != nil {
		return nil, fmt.Errorf("config.json parsen: %w", err)
	}
	// Wie beim Laden zählt jede Schreibweise des Schlüssels.
	set := map[string]json.RawMessage{}
	for _, m := range members {
		if strings.EqualFold(m.key, adminPasswordKey) && !bytes.Equal(m.value, emptyString) {
			set[m.key] = emptyString
		}
	}
	if len(set) == 0 {
		return data, nil
	}
	return mergeMembers(members, set, nil)
}

// ClearAdminPassword leert das Anfangspasswort in der Datei. Die übrigen
// Schlüssel und die Rechte bleiben.
func ClearAdminPassword(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("config.json lesen: %w", err)
	}
	cleared, err := WithoutAdminPassword(data)
	if err != nil {
		return err
	}
	if bytes.Equal(data, cleared) {
		return nil
	}
	return replaceFile(path, cleared)
}
