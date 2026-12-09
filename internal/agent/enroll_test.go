package agent

import (
	"slices"
	"testing"
)

// TestEnableCommandsStartenNeu: enroll muss einen schon laufenden Agent neu
// starten. „enable --now" und „rc-service start" ließen den alten Prozess mit
// dem alten Token weiterlaufen - LCM wies ihn weiter mit „not Authorized" ab,
// obwohl enroll Erfolg gemeldet hatte.
func TestEnableCommandsStartenNeu(t *testing.T) {
	for _, openRC := range []bool{false, true} {
		cmds := enableCommands(openRC)
		last := cmds[len(cmds)-1]
		if !slices.Contains(last, "restart") || !slices.Contains(last, serviceName) {
			t.Errorf("openRC=%v: letzter Befehl %v startet den Dienst nicht neu", openRC, last)
		}
		for _, c := range cmds {
			if slices.Contains(c, "--now") || slices.Contains(c, "start") {
				t.Errorf("openRC=%v: %v startet nur, ein laufender Agent behielte die alte Konfiguration", openRC, c)
			}
		}
	}
}

// TestEnableCommandsAktivieren: Der Dienst muss auch nach einem Neustart des
// Systems wieder hochkommen.
func TestEnableCommandsAktivieren(t *testing.T) {
	if !slices.ContainsFunc(enableCommands(false), func(c []string) bool { return slices.Equal(c, []string{"systemctl", "enable", serviceName}) }) {
		t.Error("systemd: Dienst wird nicht aktiviert")
	}
	if !slices.ContainsFunc(enableCommands(true), func(c []string) bool { return slices.Equal(c, []string{"rc-update", "add", serviceName, "default"}) }) {
		t.Error("OpenRC: Dienst wird nicht in den Runlevel aufgenommen")
	}
}
