package services

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// stageDB merkt eine Wiederherstellung mit diesem Datenbankinhalt vor.
func stageDB(bs *BackupService, content, passphrase string) error {
	archive, err := buildEncryptedArchive([]archiveFile{{Name: "app.db", Data: []byte(content)}}, "pw")
	if err != nil {
		return err
	}
	return bs.StageRestore(archive, passphrase)
}

func restoreEnv(t *testing.T) (*BackupService, string) {
	t.Helper()
	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, "app.db"), []byte("ALT"), 0o600); err != nil {
		t.Fatal(err)
	}
	return NewBackupService(nil, nil, dataDir, "", ""), dataDir
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestVorgemerkteWiederherstellungVerfaellt: Ein Neustart Tage später spielt
// keinen alten Stand mehr ein - auch nicht den einer früheren Version, deren
// Marker keine Zeit trägt.
func TestVorgemerkteWiederherstellungVerfaellt(t *testing.T) {
	old := time.Now().Add(-25 * time.Hour)
	cases := []struct {
		name, marker string
		modified     time.Time
		applied      bool
	}{
		{"frisch", time.Now().UTC().Format(time.RFC3339), time.Now(), true},
		{"abgelaufen", old.UTC().Format(time.RFC3339), time.Now(), false},
		{"marker ohne zeit, frisch", "ready\n", time.Now(), true},
		{"marker ohne zeit, alt", "ready\n", old, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bs, dataDir := restoreEnv(t)
			if err := stageDB(bs, "NEU", "pw"); err != nil {
				t.Fatal(err)
			}
			marker := filepath.Join(dataDir, restoreStagingName, restoreMarker)
			if err := os.WriteFile(marker, []byte(tc.marker), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(marker, tc.modified, tc.modified); err != nil {
				t.Fatal(err)
			}
			if got := bs.StagedRestore().Staged; got != tc.applied {
				t.Errorf("als vorgemerkt gemeldet: %v", got)
			}
			applied, err := ApplyStagedRestore(dataDir, "")
			if err != nil || applied != tc.applied {
				t.Fatalf("applied=%v err=%v", applied, err)
			}
			if want := map[bool]string{true: "NEU", false: "ALT"}[tc.applied]; readFile(t, filepath.Join(dataDir, "app.db")) != want {
				t.Errorf("datenbank ist nicht %s", want)
			}
			if RestoreStaged(dataDir) {
				t.Error("das staging liegt noch da")
			}
		})
	}
}

// TestVorgemerkteWiederherstellungVerwerfen: Sie ist sichtbar, lässt sich
// verwerfen, und ein gescheiterter zweiter Versuch lässt sie stehen.
func TestVorgemerkteWiederherstellungVerwerfen(t *testing.T) {
	bs, dataDir := restoreEnv(t)
	if bs.StagedRestore().Staged {
		t.Fatal("ohne vormerkung als vorgemerkt gemeldet")
	}
	if err := stageDB(bs, "NEU", "pw"); err != nil {
		t.Fatal(err)
	}
	if err := stageDB(bs, "ANDERS", "falsch"); err == nil {
		t.Fatal("falsche passphrase angenommen")
	}
	state := bs.StagedRestore()
	if !state.Staged || state.StagedAt == nil || state.ExpiresAt == nil || state.ExpiresAt.Sub(*state.StagedAt) != restoreMaxAge {
		t.Fatalf("stand %+v", state)
	}
	if got := readFile(t, filepath.Join(dataDir, restoreStagingName, "app.db")); got != "NEU" {
		t.Errorf("der gescheiterte versuch hat die vormerkung verändert: %q", got)
	}
	if err := bs.DiscardStagedRestore(); err != nil {
		t.Fatal(err)
	}
	if applied, err := ApplyStagedRestore(dataDir, ""); applied || err != nil {
		t.Fatalf("verworfene vormerkung angewendet: %v %v", applied, err)
	}
}

// TestGleichzeitigeWiederherstellungen: Überlappende Versuche mischen sich
// nicht und hinterlassen nichts neben dem Staging.
func TestGleichzeitigeWiederherstellungen(t *testing.T) {
	bs, dataDir := restoreEnv(t)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := stageDB(bs, "NEU", "pw"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	left, err := filepath.Glob(filepath.Join(dataDir, restoreStagingName+"*"))
	if err != nil || len(left) != 1 || !RestoreStaged(dataDir) {
		t.Errorf("reste %v %v", left, err)
	}
}
