package controllers

import "testing"

func TestAnmeldeBenutzerOhneShellZeichen(t *testing.T) {
	cases := map[string]bool{
		"": true, "root": true, "deploy-1": true, "max.muster@example.com": true, `FIRMA\max`: true, "maschine$": true, "jörg": true,
		"claude; rm": false, "a b": false, "$(id)": false, "-oProxyCommand": false, "a'b": false, "x|y": false,
	}
	for name, ok := range cases {
		err := checkGlobalSettings(globalSettingsRequest{DefaultSSHUser: &name})
		if (err == nil) != ok {
			t.Errorf("%q: %v, erlaubt erwartet %v", name, err, ok)
		}
	}
}
