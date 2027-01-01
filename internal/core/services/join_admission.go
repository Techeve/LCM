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

// ErrAddressUnverified ist die neutrale Ablehnung beim Ändern der Adresse: Sie
// lautet für eine fremde Adresse wie für eine, unter der niemand passt.
var ErrAddressUnverified = errors.New("die Adresse wurde nicht übernommen: dort antwortet nicht dieser Server mit seinem bisherigen Schlüssel, oder sie darf hier nicht eingetragen werden - ein Administrator kann das prüfen")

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
	// Das ist die frühe, verständliche Absage. Ein Name kann beim Verbinden
	// woandershin zeigen als jetzt, deshalb prüft ihn der Dialer erneut
	// (dialerFor, dsmControl) - auch den, der sich hier nicht auflösen lässt.
	if err := (netguard.Guard{}).Check(ctx, strings.TrimSpace(host), true); errors.Is(err, netguard.ErrBlocked) {
		return ErrLoopbackAdminOnly
	}
	return nil
}

// dialerFor liefert den Dialer für eine eingegebene Adresse. Bei allen außer
// Administratoren prüft er die Adresse, mit der er sich wirklich verbindet.
func (s *ServerService) dialerFor(scope repositories.AccessScope) sshx.Dialer {
	if scope.All {
		return s.dialer
	}
	return s.dialer.Guarded()
}

// dsmControl ist dialerFor für die Web-API von Synology.
func dsmControl(scope repositories.AccessScope) synology.Control {
	if scope.All {
		return nil
	}
	return netguard.Guard{}.Control
}

// addressError macht aus der Sperre beim Verbinden dieselbe Absage wie
// ensureAddressAllowed.
func addressError(err error) error {
	if errors.Is(err, netguard.ErrBlocked) {
		return ErrLoopbackAdminOnly
	}
	return err
}

// probeReconnect liest den Host-Key für das Neuverbinden und liefert den Dialer
// für die Anmeldung danach. Hat ein Administrator den LCM-Rechner eingetragen,
// dürfen seine Verwalter ihn weiter neu verbinden - aber nur genau ihn: Ein
// anderer Schlüssel heißt, dass der Name inzwischen woandershin zeigt.
func (s *ServerService) probeReconnect(scope repositories.AccessScope, server *domain.Server, host string, port int) (sshx.Dialer, string, error) {
	dialer := s.dialerFor(scope)
	fp, _, err := dialer.Probe(host, port)
	if !errors.Is(err, netguard.ErrBlocked) || host != server.Host || port != server.SSHPort {
		return dialer, fp, addressError(err)
	}
	fp, _, err = s.dialer.Probe(host, port)
	if err == nil && fp != server.HostKeyFingerprint {
		err = ErrLoopbackAdminOnly
	}
	return s.dialer, fp, err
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

// confirmNewAddress lässt jemanden ohne Admin-Rolle eine neue Adresse nur
// eintragen, wenn dort dieser Server antwortet. Erst nach dem Versuch zählt, ob
// sie fremd ist: So kommt dieselbe Ablehnung auch bei freien Adressen vor.
func (s *ServerService) confirmNewAddress(scope repositories.AccessScope, server *domain.Server, host string, port int, foreign bool) error {
	if scope.All || (host == server.Host && port == server.SSHPort) {
		return nil
	}
	// Zum Agent verbindet sich LCM nicht über die Adresse: Der Port sagt nur, wo
	// sein sshd lauscht, und eine neue Adresse ließe sich an nichts prüfen.
	if server.IsAgent() {
		if host != server.Host {
			return ErrAddressUnverified
		}
		return nil
	}
	found, known, err := s.identityAt(server, host, port)
	if err != nil || found != known || foreign {
		return ErrAddressUnverified
	}
	return nil
}

// recheckAfterProbe: Die neue Adresse abzufragen dauert, und wie lange,
// bestimmt die Gegenstelle mit. Danach muss der Aufrufer den Server noch sehen,
// die Adresse noch frei sein und das Geprüfte noch dem Eintrag entsprechen.
func (s *ServerService) recheckAfterProbe(scope repositories.AccessScope, before *domain.Server, host string, port int) error {
	current, err := s.servers.FindByID(scope, before.ID)
	if err != nil {
		return err
	}
	// Ohne Abfrage gibt es nichts zu wiederholen (confirmNewAddress).
	if scope.All || before.IsAgent() || (host == before.Host && port == before.SSHPort) {
		return nil
	}
	if current.Host != before.Host || current.SSHPort != before.SSHPort ||
		current.HostKeyFingerprint != before.HostKeyFingerprint || current.DSMCertFingerprint != before.DSMCertFingerprint {
		return ErrAddressUnverified
	}
	foreign, err := s.ensureNewAddressAllowed(scope, current, host, port)
	if err == nil && foreign {
		return ErrAddressUnverified
	}
	return err
}

// identityAt liest unter der Adresse den Fingerprint, an den LCM den Server
// bindet (found), und nennt den gemerkten (known). Die Adresse gibt jemand ohne
// Admin-Rolle ein (confirmNewAddress).
func (s *ServerService) identityAt(server *domain.Server, host string, port int) (found, known string, err error) {
	if server.IsSynologyDSM() {
		found, err = synology.ProbeFingerprint(host, port, netguard.Guard{}.Control)
		return found, server.DSMCertFingerprint, err
	}
	found, _, err = s.dialer.Guarded().Probe(host, port)
	return found, server.HostKeyFingerprint, err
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
	return fmt.Errorf("login fehlgeschlagen: %w", addressError(err))
}
