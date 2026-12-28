package router_test

// Die Rechte-Matrix: Jede Route der App wird eingeordnet und gegen Anmeldung,
// Rechte, Mandantengrenzen, Entzug eines Zugangs und die Demo-Sperre geprüft.
// Eine neue Route ohne Einordnung oder ohne Sichtbereichsprüfung macht den Test
// rot.

import "testing"

func TestRechteMatrix(t *testing.T) {
	// Kein Dienst darf nach außen: auch HTTP-Clients nicht.
	sperreHTTP(t, &netzWache{})

	t.Run("jede Route ist eingeordnet", func(t *testing.T) {
		t.Parallel()
		pruefeVollstaendigkeit(t, baueMatrixApp(t))
	})
	t.Run("ohne Anmeldung und ohne Recht", pruefeZugang)
	t.Run("Mandanten über den Pfad", pruefeMandantenPfad)
	t.Run("Mandanten über Rumpf und Filter", pruefeMandantenRumpf)
	t.Run("Sammelaktion erfasst nur eigene Server", pruefeSammelaktion)
	t.Run("Listen und Übersichten", pruefeListen)
	t.Run("Demo", pruefeDemo)
	t.Run("Entzug", pruefeEntzug)
	t.Run("Entzug bei Cookie-Sitzung", pruefeCookieSitzung)
	t.Run("Einmal-Fahrkarten", pruefeEinmal)
	t.Run("Aktivierungslink gilt einmal", pruefeAktivierungslink)
	t.Run("Linux-Aktivierungslink", pruefeLinuxAktivierungslink)
	t.Run("2FA-Zwischenschritt", pruefeZwischenschritt)
}
