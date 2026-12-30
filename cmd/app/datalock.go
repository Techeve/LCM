package main

import (
	"errors"
	"log/slog"

	"LCM/internal/control"
	"LCM/internal/i18n"
)

// errDataDirLocked: Ein anderer Prozess hält die Sperre auf dem
// Datenverzeichnis, die das verbietet.
var errDataDirLocked = errors.New("datenverzeichnis ist gesperrt")

// holdDataDir belegt das Datenverzeichnis für die Laufzeit des Dienstes. Die
// Sperre endet mit dem Prozess. Mehrere Dienste dürfen sie nebeneinander
// halten, eine laufende Schlüssel-Rotation schließt sie aus.
func holdDataDir(dataDir string) (release func(), err error) {
	release, err = lockDataDir(dataDir, false)
	if errors.Is(err, errDataDirLocked) {
		return nil, errors.New(i18n.T(
			"the master key of this data directory is being rotated (`lcm rotate-db-key`) - start the service again afterwards",
			"der Master-Key dieses Datenverzeichnisses wird gerade rotiert (`lcm rotate-db-key`) - den Dienst danach wieder starten"))
	}
	if err != nil {
		slog.Warn("data directory cannot be locked - never run `lcm rotate-db-key` while the service is running", "error", err)
		return func() {}, nil
	}
	return release, nil
}

// lockForRotation belegt das Datenverzeichnis allein. Solange ein Dienst
// läuft, gelingt das nicht.
func lockForRotation(dataDir string) (release func(), err error) {
	running := errors.New(i18n.T(
		"the LCM service is still running on this data directory - stop it first (systemd: `systemctl stop lcm`; Docker: stop the container and run the command in a one-off container), then rotate",
		"auf diesem Datenverzeichnis läuft noch der LCM-Dienst - erst beenden (systemd: `systemctl stop lcm`; Docker: Container anhalten und das Kommando in einem Einmal-Container ausführen), dann rotieren"))
	release, err = lockDataDir(dataDir, true)
	if errors.Is(err, errDataDirLocked) {
		return nil, running
	}
	if err != nil {
		return nil, err
	}
	// Ein Dienst aus einem älteren Stand hält keine Sperre, bedient aber die
	// Steuerbuchse.
	if err := control.Call(control.SocketPath(dataDir), cmdTLSStatus, nil); !errors.Is(err, control.ErrUnreachable) {
		release()
		return nil, running
	}
	return release, nil
}
