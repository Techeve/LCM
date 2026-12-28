package config

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
)

// hostKeys sind die Werte, die nur für diesen Host gelten: Programme, die LCM
// startet, Dateien und Verzeichnisse außerhalb des Datenverzeichnisses und der
// Dienst, an den der Paketbestand zum Scannen geht. Sie legt fest, wer den Host
// verwaltet - nie ein wiederhergestelltes Backup.
var hostKeys = []string{
	"acme_dns_exec", "trivy_path", "trivy_url", "trivy_token",
	"log_file", "backup_dir", "tls_ca_cert", "tls_ca_key", "tls_certificates",
}

// KeepHostValues setzt in der Datei restored die hostKeys auf den Stand von
// current. Was dort fehlt oder nicht lesbar ist, fehlt danach auch in restored,
// es gilt dann die Vorgabe.
func KeepHostValues(restored, current string) error {
	data, err := os.ReadFile(restored)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	members, err := readMembers(data)
	if err != nil {
		return err
	}
	members = slices.DeleteFunc(members, func(m member) bool { return slices.Contains(hostKeys, m.key) })
	merged, err := mergeMembers(members, hostValues(current), hostKeys)
	if err != nil {
		return err
	}
	return replaceFile(restored, merged)
}

func hostValues(path string) map[string]json.RawMessage {
	values := map[string]json.RawMessage{}
	data, err := os.ReadFile(path)
	if err != nil {
		return values
	}
	members, err := readMembers(data)
	if err != nil {
		return values
	}
	for _, m := range members {
		if slices.Contains(hostKeys, m.key) {
			values[m.key] = m.value
		}
	}
	return values
}
