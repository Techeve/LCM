package services_test

import (
	"errors"
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// TestBackupDirDefaultPrefill prüft, dass das Backup-Verzeichnis in den
// Einstellungen immer gesetzt ist: WithDefaultBackupDir belegt ein leeres
// backup_dir sofort vor, und ein über das Formular geleertes Feld fällt auf
// den Standard zurück - die UI zeigt so stets das tatsächliche Backup-Ziel.
func TestBackupDirDefaultPrefill(t *testing.T) {
	svc, repo := newSettingsService(t)

	// Frische Instanz: backup_dir ist leer → wird mit dem Standard vorbelegt.
	svc.WithDefaultBackupDir("/srv/lcm/backups")
	got, err := repo.Get()
	if err != nil {
		t.Fatal(err)
	}
	if got.BackupDir != "/srv/lcm/backups" {
		t.Fatalf("backup_dir = %q, erwartet Vorbelegung mit Standard", got.BackupDir)
	}

	// Eigener Pfad bleibt erhalten.
	if _, err := svc.UpdateBackupSettings(services.BackupSettingsInput{
		Enabled: true, IntervalHours: 24, Retention: 14, Dir: "/mnt/extern",
		Passphrase: "test-backup-passphrase",
	}, "admin"); err != nil {
		t.Fatal(err)
	}
	got, _ = repo.Get()
	if got.BackupDir != "/mnt/extern" {
		t.Fatalf("backup_dir = %q, erwartet eigenen Pfad", got.BackupDir)
	}

	// Geleertes Feld (auch nur Whitespace) fällt auf den Standard zurück.
	if _, err := svc.UpdateBackupSettings(services.BackupSettingsInput{
		Enabled: true, IntervalHours: 24, Retention: 14, Dir: "   ",
	}, "admin"); err != nil {
		t.Fatal(err)
	}
	got, _ = repo.Get()
	if got.BackupDir != "/srv/lcm/backups" {
		t.Fatalf("backup_dir = %q, erwartet Rückfall auf Standard", got.BackupDir)
	}

	// Ein bereits gesetzter Wert wird von WithDefaultBackupDir NICHT überschrieben.
	svc.WithDefaultBackupDir("/anderswo")
	got, _ = repo.Get()
	if got.BackupDir != "/srv/lcm/backups" {
		t.Fatalf("backup_dir = %q, Vorbelegung darf gesetzte Werte nicht überschreiben", got.BackupDir)
	}
}

// TestBackupDirGeprueftImBackupFormular: Das Backup-Formular prüft das
// Verzeichnis wie die globalen Einstellungen - relativ oder mit
// Sonderzeichen wird es abgelehnt und nicht gespeichert.
func TestBackupDirGeprueftImBackupFormular(t *testing.T) {
	svc, repo := newSettingsService(t)
	svc.WithDefaultBackupDir("/srv/lcm/backups")
	for _, dir := range []string{"backups", "../backups", "/srv/lcm;rm -rf /", "/srv/$HOME"} {
		_, err := svc.UpdateBackupSettings(services.BackupSettingsInput{
			Enabled: true, IntervalHours: 24, Retention: 14, Dir: dir,
			Passphrase: "test-backup-passphrase",
		}, "admin")
		if !errors.Is(err, services.ErrBackupDirInvalid) {
			t.Errorf("Dir %q: erwartet ErrBackupDirInvalid, bekam %v", dir, err)
		}
	}
	got, _ := repo.Get()
	if got.BackupDir != "/srv/lcm/backups" {
		t.Errorf("backup_dir = %q, ein abgelehnter Pfad darf nicht gespeichert werden", got.BackupDir)
	}
	// Ein gültiger Pfad wird bereinigt gespeichert.
	if _, err := svc.UpdateBackupSettings(services.BackupSettingsInput{
		Enabled: true, IntervalHours: 24, Retention: 14, Dir: "/mnt//extern/",
		Passphrase: "test-backup-passphrase",
	}, "admin"); err != nil {
		t.Fatal(err)
	}
	if got, _ := repo.Get(); got.BackupDir != "/mnt/extern" {
		t.Errorf("backup_dir = %q, erwartet /mnt/extern", got.BackupDir)
	}
}

// TestBackupPassphraseHinterlegbar (R2-027): Die Passphrase ist über die
// Einstellungen setzbar (verschlüsselt), das GEPLANTE Backup (leerer
// Parameter, keine Umgebungsvariable) benutzt sie - und Aktivieren ohne
// jede Passphrase wird abgelehnt statt still auf ewig zu scheitern.
func TestBackupPassphraseHinterlegbar(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv(services.EnvBackupPassphrase, "") // Umgebung ausdrücklich leer

	// Aktivieren ohne Passphrase: klare Ablehnung.
	_, err := env.Settings.UpdateBackupSettings(services.BackupSettingsInput{
		Enabled: true, IntervalHours: 24, Retention: 14,
	}, "admin")
	if !errors.Is(err, services.ErrBackupNeedsPassphrase) {
		t.Fatalf("aktivieren ohne Passphrase muss abgelehnt werden, bekam: %v", err)
	}

	// Mit Passphrase: angenommen, verschlüsselt gespeichert (nie Klartext).
	if _, err := env.Settings.UpdateBackupSettings(services.BackupSettingsInput{
		Enabled: true, IntervalHours: 24, Retention: 14, Passphrase: "korrekt-pferd-batterie",
	}, "admin"); err != nil {
		t.Fatalf("mit Passphrase: %v", err)
	}
	st, _ := repositories.NewSettingsRepository(env.DB()).Get()
	if st.BackupPassphraseEnc == "" || strings.Contains(st.BackupPassphraseEnc, "korrekt-pferd") {
		t.Fatalf("Passphrase muss verschlüsselt gespeichert sein: %q", st.BackupPassphraseEnc)
	}
	if !env.Settings.BackupPassphraseStored() {
		t.Error("BackupPassphraseStored muss true melden")
	}
}

// TestBackupEmpfaengerErsetzenPassphrase: Mit hinterlegten Empfänger-Schlüsseln
// lässt sich das geplante Backup ohne Passphrase aktivieren; Müll in der
// Liste wird beim Speichern abgewiesen, ein leeres Feld räumt sie wieder ab.
func TestBackupEmpfaengerErsetzenPassphrase(t *testing.T) {
	env := newTestEnv(t)
	t.Setenv(services.EnvBackupPassphrase, "")
	pub, _, err := services.GenerateBackupRecipient()
	if err != nil {
		t.Fatal(err)
	}

	_, err = env.Settings.UpdateBackupSettings(services.BackupSettingsInput{
		Enabled: true, IntervalHours: 24, Retention: 14, Recipients: "kein-schluessel",
	}, "admin")
	if !errors.Is(err, services.ErrSettingInvalid) {
		t.Fatalf("ungültiger empfänger muss abgewiesen werden, bekam %v", err)
	}

	got, err := env.Settings.UpdateBackupSettings(services.BackupSettingsInput{
		Enabled: true, IntervalHours: 24, Retention: 14, Recipients: "# tony\n" + pub + "\n",
	}, "admin")
	if err != nil {
		t.Fatalf("aktivieren mit empfängern: %v", err)
	}
	if got.BackupRecipients != pub {
		t.Errorf("empfänger nicht bereinigt gespeichert: %q", got.BackupRecipients)
	}

	// Empfänger weg und keine Passphrase: „eingeschaltet" wäre wieder leer.
	_, err = env.Settings.UpdateBackupSettings(services.BackupSettingsInput{
		Enabled: true, IntervalHours: 24, Retention: 14,
	}, "admin")
	if !errors.Is(err, services.ErrBackupNeedsPassphrase) {
		t.Fatalf("ohne empfänger und passphrase muss abgelehnt werden, bekam %v", err)
	}
}

// Die gespeicherte Passphrase lässt sich ausdrücklich entfernen - nicht, solange
// sie der einzige Weg des eingeschalteten Zeitplans ist.
func TestGespeichertePassphraseEntfernen(t *testing.T) {
	pub, _, err := services.GenerateBackupRecipient()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name       string
		enabled    bool
		recipients string
		env        string
		want       error
	}{
		{name: "Zeitplan aus", enabled: false},
		{name: "Zeitplan mit Empfängern", enabled: true, recipients: pub},
		{name: "Zeitplan mit Passphrase aus der Umgebung", enabled: true, env: "korrekt-pferd-umgebung"},
		{name: "Zeitplan ohne anderen Weg", enabled: true, want: services.ErrBackupPassphraseInUse},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newTestEnv(t)
			t.Setenv(services.EnvBackupPassphrase, tt.env)
			if _, err := env.Settings.UpdateBackupSettings(services.BackupSettingsInput{
				Enabled: tt.enabled, IntervalHours: 24, Retention: 14,
				Passphrase: "korrekt-pferd-batterie", Recipients: tt.recipients,
			}, "admin"); err != nil {
				t.Fatal(err)
			}

			err := env.Settings.RemoveBackupPassphrase("admin")
			if !errors.Is(err, tt.want) {
				t.Fatalf("Entfernen = %v, erwartet %v", err, tt.want)
			}
			if stored := env.Settings.BackupPassphraseStored(); stored != (tt.want != nil) {
				t.Errorf("Passphrase gespeichert = %v", stored)
			}
			var audits int64
			env.DB().Model(&domain.AuditLog{}).Where("action = ?", "settings.backup.passphrase_removed").Count(&audits)
			if audited := audits == 1; audited != (tt.want == nil) {
				t.Errorf("Audit-Einträge = %d", audits)
			}
		})
	}
}
