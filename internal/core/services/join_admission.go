package services

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"LCM/internal/core/domain"
	"LCM/internal/infrastructure/netguard"
	"LCM/internal/infrastructure/sshx"
	"LCM/internal/infrastructure/synology"
	"LCM/internal/storage/repositories"
)

// Was vor der Aufnahme oder dem Neuverbinden eines Servers geprüft wird: wohin
// die Verbindung geht, wer die Gegenstelle ist und ob LCM den Rechner schon
// verwaltet.

// ErrJoinRejected ist die neutrale Ablehnung für Verwalter: Sie sagt nicht, ob
// ein Rechner bereits zu jemand anderem gehört, und deckt deshalb auch das
// abgelehnte Passwort ab.
var ErrJoinRejected = errors.New("Anmeldung nicht möglich: Benutzername oder Passwort stimmen nicht, die Passwort-Anmeldung ist nicht erlaubt oder dieser Rechner darf hier nicht aufgenommen werden - ein Administrator kann das prüfen")

// FingerprintRequiredError: Ohne bestätigten Fingerprint gingen die
// Zugangsdaten an eine Gegenstelle, die niemand gesehen hat. Fingerprint ist
// der vorgefundene, zum Prüfen und Bestätigen.
type FingerprintRequiredError struct{ Fingerprint string }

func (e *FingerprintRequiredError) Error() string {
	return "bestätigter Fingerprint fehlt (vorgefunden: " + e.Fingerprint + ")"
}

// confirmFingerprint vergleicht den bestätigten mit dem vorgefundenen Wert.
func confirmFingerprint(confirmed, found string) error {
	switch confirmed {
	case "":
		return &FingerprintRequiredError{Fingerprint: found}
	case found:
		return nil
	}
	return ErrFingerprintMismatch
}

// resolveTimeout begrenzt die Auflösung einer eingegebenen Adresse.
const resolveTimeout = 5 * time.Second

// ensureAddressAllowed lässt nur Administratoren Adressen des eigenen
// Rechners eintragen: Ein solcher Eintrag gilt als LCM-Host und bekommt
// Dienste, Zugangsdaten und Selbstupdate, die für die ganze Instanz wirken.
// Geprüft wird auch, wohin ein Name zeigt; private Netze bleiben offen.
func ensureAddressAllowed(scope repositories.AccessScope, host string) error {
	if scope.All {
		return nil
	}
	if domain.PointsToOwnMachine(host) {
		return ErrLoopbackAdminOnly
	}
	ctx, cancel := context.WithTimeout(context.Background(), resolveTimeout)
	defer cancel()
	// Ein Name, der sich nicht auflösen lässt, führt nirgendwohin; das meldet
	// die Verbindung selbst.
	if err := (netguard.Guard{}).Check(ctx, strings.TrimSpace(host), true); errors.Is(err, netguard.ErrBlocked) {
		return ErrLoopbackAdminOnly
	}
	return nil
}

// checkHolders bewertet die Server, die einer Aufnahme im Weg stehen. Wer
// einen davon sieht, erfährt, dass er belegt ist. Sonst meldet foreign einen
// fremden Server: Der Aufrufer lehnt dann neutral ab, sobald feststeht, dass
// auch ein freier Rechner so antworten könnte.
func (s *ServerService) checkHolders(scope repositories.AccessScope, ids []uint) (foreign bool, err error) {
	if len(ids) > 0 && scope.All {
		return false, ErrServerHostTaken
	}
	for _, id := range ids {
		_, err := s.servers.FindByID(scope, id)
		if err == nil {
			return false, ErrServerHostTaken
		}
		if !errors.Is(err, repositories.ErrNotFound) {
			return false, err
		}
	}
	return len(ids) > 0, nil
}

// checkAddress wendet checkHolders auf die eingegebene Adresse an.
func (s *ServerService) checkAddress(scope repositories.AccessScope, host string, port int, excludeID uint) (foreign bool, err error) {
	ids, err := s.servers.HostHolders(host, port, excludeID)
	if err != nil {
		return false, err
	}
	return s.checkHolders(scope, ids)
}

// admitMachine erkennt einen verwalteten Rechner an seinem Host-Key, unter
// welcher Adresse er auch angegeben wird: Die Einrichtung überschriebe sonst
// den Zugang des bestehenden Eintrags. Geklonte Maschinen teilen sich den
// Schlüssel, deshalb ist es für Administratoren kein Verbot, sondern ein
// Hinweis (note) fürs Protokoll.
func (s *ServerService) admitMachine(scope repositories.AccessScope, fingerprint string, excludeID uint) (note string, err error) {
	holders, err := s.servers.HostKeyHolders(fingerprint, excludeID)
	if err != nil || len(holders) == 0 {
		return "", err
	}
	if scope.All {
		names := make([]string, len(holders))
		for i := range holders {
			names[i] = holders[i].Name
		}
		return fmt.Sprintf("HINWEIS: Diesen Host-Key führt LCM bereits bei %s. Ist es dieselbe Maschine und kein Klon, "+
			"einen der Einträge entfernen.\n\n", strings.Join(names, ", ")), nil
	}
	ids := make([]uint, len(holders))
	for i := range holders {
		ids[i] = holders[i].ID
	}
	foreign, err := s.checkHolders(scope, ids)
	if foreign {
		return "", ErrJoinRejected
	}
	return "", err
}

// loginError macht aus einem abgelehnten Passwort für Verwalter die neutrale
// Ablehnung: Sonst unterschiede es einen freien von einem fremden Rechner.
func loginError(scope repositories.AccessScope, err error) error {
	rejected := errors.Is(err, sshx.ErrPasswordRejected) || errors.Is(err, sshx.ErrPasswordAuthUnavailable) ||
		errors.Is(err, synology.ErrAuth)
	if !scope.All && rejected {
		return ErrJoinRejected
	}
	return fmt.Errorf("login fehlgeschlagen: %w", err)
}
