package storage

import (
	"strings"
	"testing"

	"gorm.io/gorm"

	"LCM/internal/core/domain"
)

// TestMitgelieferteAnwendungenSindGueltig ist die Abnahme des Katalogs: Ein
// Eintrag, dessen Merkmale sich nicht zerlegen lassen, wird beim Scan
// stillschweigend übersprungen - die Anwendung würde nie gefunden, und niemand
// merkte es.
func TestMitgelieferteAnwendungenSindGueltig(t *testing.T) {
	slugs, names := map[string]bool{}, map[string]bool{}
	for _, entry := range builtinAppEntries() {
		e := entry
		if err := domain.ValidateAppEntry(&e); err != nil {
			t.Errorf("%s: %v", entry.Slug, err)
			continue
		}
		if slugs[entry.Slug] {
			t.Errorf("%s: technischer Name doppelt", entry.Slug)
		}
		if names[entry.Name] {
			t.Errorf("%s: Anzeigename doppelt", entry.Name)
		}
		slugs[entry.Slug], names[entry.Name] = true, true

		// Ein Versionsmuster ohne Versionskommando trifft nie zu.
		if entry.VersionPattern != "" && entry.VersionCommand == "" {
			t.Errorf("%s: Muster ohne Versionskommando", entry.Slug)
		}
		// Eine Quelle für die neueste Version nützt nur, wenn es eine
		// installierte zum Vergleichen gibt und der Vergleich an ist.
		if entry.LatestSource != "" {
			if entry.VersionCommand == "" {
				t.Errorf("%s: Quelle hinterlegt, aber keine installierte Version ermittelbar", entry.Slug)
			}
			if entry.Compare == domain.CompareNone {
				t.Errorf("%s: Quelle hinterlegt, aber Vergleich abgeschaltet", entry.Slug)
			}
		}
	}
}

// TestMitgelieferteAnwendungenZeigenAufDenRichtigenOrt: Merkmale, die auf
// Verzeichnisse der Paketverwaltung zeigen, wären sinnlos - was dort liegt,
// gehört einem Paket und wird beim Scan ohnehin aussortiert.
func TestMitgelieferteAnwendungenZeigenAufDenRichtigenOrt(t *testing.T) {
	for _, entry := range builtinAppEntries() {
		markers, err := domain.ParseAppMarkers(entry.Markers)
		if err != nil {
			continue // schon vom Gültigkeits-Test gemeldet
		}
		for _, m := range markers {
			if m.Kind != domain.MarkerPath {
				continue
			}
			for _, verwaltet := range []string{"/usr/bin/", "/usr/sbin/", "/usr/lib/", "/etc/"} {
				if strings.HasPrefix(m.Value, verwaltet) {
					t.Errorf("%s: %q liegt im Bereich der Paketverwaltung", entry.Slug, m.Value)
				}
			}
		}
	}
}

// TestMitgelieferteAnwendungenWerdenAktualisiert: Ein einmal ausgeliefertes
// falsches Merkmal muss sich nachziehen lassen, ohne dass jemand die
// Datenbank anfasst.
func TestMitgelieferteAnwendungenWerdenAktualisiert(t *testing.T) {
	db := newMigrationTestDB(t)

	old := domain.AppCatalogEntry{
		Slug: "adguard-home", Name: "AdGuard", Builtin: true, Enabled: false,
		Description: "alter Stand", Markers: "path /falscher/pfad", Compare: domain.CompareNone,
	}
	if err := db.Create(&old).Error; err != nil {
		t.Fatal(err)
	}
	// Abgeschaltet gehört hier gesetzt statt beim Anlegen: Die Spalte trägt
	// den Vorgabewert true, und gorm haelt bei einem Struct-Create das falsche
	// Bool für „nicht gesetzt" und nimmt die Vorgabe.
	if err := db.Model(&domain.AppCatalogEntry{ID: old.ID}).Update("enabled", false).Error; err != nil {
		t.Fatal(err)
	}
	if err := ensureAppEntries(db); err != nil {
		t.Fatalf("seeding: %v", err)
	}

	var updated domain.AppCatalogEntry
	if err := db.Where("slug = ?", "adguard-home").First(&updated).Error; err != nil {
		t.Fatal(err)
	}
	if updated.ID != old.ID {
		t.Error("der Eintrag wurde ersetzt statt aktualisiert")
	}
	if !strings.Contains(updated.Markers, "/opt/AdGuardHome") {
		t.Errorf("die Merkmale wurden nicht nachgezogen: %q", updated.Markers)
	}
	// Abgeschaltet lassen, was jemand abgeschaltet hat: Das ist eine
	// Betriebsentscheidung, kein Stammdatum.
	if updated.Enabled {
		t.Error("das Seeding hat den Eintrag wieder eingeschaltet")
	}
}

// TestSelbstAngelegteAnwendungBleibt: Wer einen Eintrag unter demselben
// technischen Namen selbst angelegt hat, behält ihn.
func TestSelbstAngelegteAnwendungBleibt(t *testing.T) {
	db := newMigrationTestDB(t)

	eigen := domain.AppCatalogEntry{
		Slug: "adguard-home", Name: "Mein AdGuard", Builtin: false, Enabled: true,
		Markers: "path /srv/adguard/AdGuardHome", Compare: domain.CompareNone,
	}
	if err := db.Create(&eigen).Error; err != nil {
		t.Fatal(err)
	}
	if err := ensureAppEntries(db); err != nil {
		t.Fatalf("seeding: %v", err)
	}

	var nachher domain.AppCatalogEntry
	if err := db.Where("slug = ?", "adguard-home").First(&nachher).Error; err != nil {
		t.Fatal(err)
	}
	if nachher.Name != "Mein AdGuard" || !strings.Contains(nachher.Markers, "/srv/adguard") {
		t.Errorf("der eigene Eintrag wurde überschrieben: %+v", nachher)
	}
}

// TestMitgelieferteAnwendungenSindZweisprachig: dieselbe Zusage wie bei den
// Regelbausteinen - der Katalog steht in der Datenbank, nicht im
// Sprachkatalog der Oberfläche.
func TestMitgelieferteAnwendungenSindZweisprachig(t *testing.T) {
	for _, entry := range builtinAppEntries() {
		if strings.TrimSpace(entry.DescriptionEN) == "" {
			t.Errorf("%s: keine englische Beschreibung", entry.Slug)
		}
		if strings.TrimSpace(entry.NameEN) == "" {
			t.Errorf("%s: kein englischer Name", entry.Slug)
		}
		// Produktnamen wie "Nextcloud" sind in beiden Sprachen gleich - hier
		// wird deshalb nur die Beschreibung auf Verschiedenheit geprüft.
		if entry.DescriptionEN == entry.Description {
			t.Errorf("%s: englische Beschreibung gleicht der deutschen", entry.Slug)
		}
	}
}

// adguardSeeded fährt das Seeding wie beim Start: Eintrag, dann Aktionen.
func adguardSeeded(t *testing.T, db *gorm.DB) {
	t.Helper()
	if err := ensureAppEntries(db); err != nil {
		t.Fatalf("katalog: %v", err)
	}
	if err := ensureAppActions(db); err != nil {
		t.Fatalf("aktionen: %v", err)
	}
}

func adguardEntry(t *testing.T, db *gorm.DB) domain.AppCatalogEntry {
	t.Helper()
	var entry domain.AppCatalogEntry
	if err := db.Where("slug = ?", "adguard-home").First(&entry).Error; err != nil {
		t.Fatal(err)
	}
	return entry
}

func actionByName(t *testing.T, db *gorm.DB, name string) *domain.CustomAction {
	t.Helper()
	var found []domain.CustomAction
	if err := db.Where("name = ?", name).Find(&found).Error; err != nil {
		t.Fatal(err)
	}
	if len(found) == 0 {
		return nil
	}
	return &found[0]
}

// TestAdguardAktionenWerdenAngelegtUndVerknuepft: Auf einer frischen
// Datenbank hat AdGuard Home von Anfang an Sicherung und Update.
func TestAdguardAktionenWerdenAngelegtUndVerknuepft(t *testing.T) {
	db := newMigrationTestDB(t)
	adguardSeeded(t, db)

	entry := adguardEntry(t, db)
	backup := actionByName(t, db, "AdGuard Home sichern")
	update := actionByName(t, db, "AdGuard Home aktualisieren")
	if backup == nil || update == nil {
		t.Fatalf("Aktionen fehlen: sichern=%v aktualisieren=%v", backup, update)
	}
	if entry.BackupActionID == nil || *entry.BackupActionID != backup.ID {
		t.Errorf("Sicherung nicht verknüpft: %v", entry.BackupActionID)
	}
	if entry.UpdateActionID == nil || *entry.UpdateActionID != update.ID {
		t.Errorf("Update nicht verknüpft: %v", entry.UpdateActionID)
	}
	if !strings.Contains(update.Commands, "/opt/AdGuardHome/AdGuardHome --update") {
		t.Errorf("Update-Kommando: %q", update.Commands)
	}
	if !strings.Contains(backup.Commands, "--exclude=querylog.json") || strings.Contains(backup.Commands, "*") {
		t.Errorf("Sicherungs-Kommando: %q", backup.Commands)
	}
}

// TestAdguardSeedingIstBeiJedemStartGleich: Ein zweiter Start ändert nichts
// und legt nichts doppelt an.
func TestAdguardSeedingIstBeiJedemStartGleich(t *testing.T) {
	db := newMigrationTestDB(t)
	adguardSeeded(t, db)
	adguardSeeded(t, db)

	var n int64
	db.Model(&domain.CustomAction{}).Count(&n)
	if n != 2 {
		t.Errorf("%d Aktionen statt 2", n)
	}
	if entry := adguardEntry(t, db); entry.BackupActionID == nil || entry.UpdateActionID == nil {
		t.Error("die Verknüpfung ging beim zweiten Start verloren")
	}
}

// TestEigeneAktionAmEintragBleibt: Hat der Betreiber schon etwas eingetragen,
// wird nichts davon ersetzt oder ergänzt.
func TestEigeneAktionAmEintragBleibt(t *testing.T) {
	db := newMigrationTestDB(t)
	if err := ensureAppEntries(db); err != nil {
		t.Fatal(err)
	}
	eigen := domain.CustomAction{Name: "Mein AdGuard-Update", Commands: "meinupdate"}
	if err := db.Create(&eigen).Error; err != nil {
		t.Fatal(err)
	}
	entry := adguardEntry(t, db)
	if err := db.Model(&entry).Update("update_action_id", eigen.ID).Error; err != nil {
		t.Fatal(err)
	}

	if err := ensureAppActions(db); err != nil {
		t.Fatal(err)
	}
	after := adguardEntry(t, db)
	if after.UpdateActionID == nil || *after.UpdateActionID != eigen.ID {
		t.Errorf("die eigene Update-Aktion wurde ersetzt: %v", after.UpdateActionID)
	}
	if after.BackupActionID != nil {
		t.Errorf("neben der eigenen Aktion wurde eine Sicherung verknüpft: %v", *after.BackupActionID)
	}
}

// TestEntfernteVerknuepfungKommtNichtWieder: Wer die Verweise bewusst leert
// (oder die Aktionen löscht), bekommt sie beim nächsten Start nicht zurück.
func TestEntfernteVerknuepfungKommtNichtWieder(t *testing.T) {
	db := newMigrationTestDB(t)
	adguardSeeded(t, db)

	entry := adguardEntry(t, db)
	if err := db.Model(&entry).Updates(map[string]any{"backup_action_id": nil, "update_action_id": nil}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Where("name LIKE ?", "AdGuard Home %").Delete(&domain.CustomAction{}).Error; err != nil {
		t.Fatal(err)
	}

	adguardSeeded(t, db)
	after := adguardEntry(t, db)
	if after.BackupActionID != nil || after.UpdateActionID != nil {
		t.Errorf("die Verknüpfung wurde wieder gesetzt: %v / %v", after.BackupActionID, after.UpdateActionID)
	}
	if actionByName(t, db, "AdGuard Home sichern") != nil || actionByName(t, db, "AdGuard Home aktualisieren") != nil {
		t.Error("gelöschte Aktionen wurden neu angelegt")
	}
}

// TestBestandsEintragWirdEinmalVorbelegt: Der Fall des gemeldeten Betreibers -
// der Eintrag existiert schon, ohne Aktionen und ohne Vermerk.
func TestBestandsEintragWirdEinmalVorbelegt(t *testing.T) {
	db := newMigrationTestDB(t)
	if err := ensureAppEntries(db); err != nil {
		t.Fatal(err)
	}
	if entry := adguardEntry(t, db); entry.ActionsSeeded || entry.UpdateActionID != nil {
		t.Fatalf("Ausgangslage unerwartet: %+v", entry)
	}
	adguardSeeded(t, db)
	entry := adguardEntry(t, db)
	if entry.UpdateActionID == nil || !entry.ActionsSeeded {
		t.Errorf("nicht vorbelegt: %+v", entry)
	}
}

// TestGleichnamigeEigeneAktionBleibtUnangetastet: Der Name ist eindeutig; eine
// Aktion, die der Betreiber so genannt hat, gehört ihm - sie wird weder
// überschrieben noch verknüpft, die andere aber ganz normal angelegt.
func TestGleichnamigeEigeneAktionBleibtUnangetastet(t *testing.T) {
	db := newMigrationTestDB(t)
	eigen := domain.CustomAction{Name: "AdGuard Home sichern", Description: "meine", Commands: "mein-backup"}
	if err := db.Create(&eigen).Error; err != nil {
		t.Fatal(err)
	}
	adguardSeeded(t, db)

	after := actionByName(t, db, "AdGuard Home sichern")
	if after.Commands != "mein-backup" || after.Description != "meine" {
		t.Errorf("die eigene Aktion wurde verändert: %+v", after)
	}
	entry := adguardEntry(t, db)
	if entry.BackupActionID != nil {
		t.Errorf("die fremde Aktion wurde verknüpft: %d", *entry.BackupActionID)
	}
	if entry.UpdateActionID == nil {
		t.Error("das Update wurde nicht verknüpft")
	}
}

// TestSelbstAngelegterAdguardEintragBekommtKeineAktionen: Wie beim Katalog
// selbst: Ein Eintrag, der nicht mitgeliefert ist, bleibt außen vor.
func TestSelbstAngelegterAdguardEintragBekommtKeineAktionen(t *testing.T) {
	db := newMigrationTestDB(t)
	eigen := domain.AppCatalogEntry{
		Slug: "adguard-home", Name: "Mein AdGuard", Builtin: false, Enabled: true,
		Markers: "path /srv/adguard/AdGuardHome", Compare: domain.CompareNone,
	}
	if err := db.Create(&eigen).Error; err != nil {
		t.Fatal(err)
	}
	if err := ensureAppActions(db); err != nil {
		t.Fatal(err)
	}
	if after := adguardEntry(t, db); after.UpdateActionID != nil || after.ActionsSeeded {
		t.Errorf("der eigene Eintrag wurde angefasst: %+v", after)
	}
	var n int64
	db.Model(&domain.CustomAction{}).Count(&n)
	if n != 0 {
		t.Errorf("%d Aktionen angelegt", n)
	}
}
