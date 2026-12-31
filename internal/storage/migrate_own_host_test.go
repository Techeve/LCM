package storage

import (
	"testing"

	"LCM/internal/core/domain"
)

// Bestehende Installationen bekommen das Merkmal nachträglich. Es steht auf
// „nicht erkannt“, bis LCM beim Start den Host-Key vergleicht.
func TestMigrateErgaenztDasMerkmalDesEigenenRechners(t *testing.T) {
	db, _ := setupEncDB(t)
	server := &domain.Server{Name: "lcm", Host: "localhost", SSHPort: 2222, ServiceUser: "lcm", HostKeyFingerprint: "f", PrivateKeyEnc: "k"}
	if err := db.Create(server).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("ALTER TABLE servers DROP COLUMN own_host").Error; err != nil {
		t.Fatal(err)
	}
	if err := Migrate(db); err != nil {
		t.Fatal(err)
	}
	var unknown int64
	if err := db.Table("servers").Where("own_host = ?", false).Count(&unknown).Error; err != nil || unknown != 1 {
		t.Errorf("%d Einträge ohne Merkmal, erwartet 1 (%v)", unknown, err)
	}
}
