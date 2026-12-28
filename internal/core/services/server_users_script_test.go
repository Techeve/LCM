package services

import (
	"strings"
	"testing"
)

// TestSystemkontoNichtUeberDieUebersicht: Auch das Skript selbst fasst ein
// System- oder Dienstkonto nicht an.
func TestSystemkontoNichtUeberDieUebersicht(t *testing.T) {
	for name, script := range map[string]string{
		"voll sperren":     disableUserScript("max"),
		"voll freigeben":   enableUserScript("max"),
		"helper sperren":   helperCall("user_disable max"),
		"helper freigeben": helperCall("user_enable max"),
	} {
		box := newScriptBox(t, "runuser")
		box.write(boxUID, "33\n", 0o644)
		code, out := box.run(script, "")
		if code == 0 || strings.Contains(box.read("log"), "usermod") {
			t.Errorf("%s: exit %d, ausgabe %q, log %q", name, code, out, box.read("log"))
		}
	}
}
