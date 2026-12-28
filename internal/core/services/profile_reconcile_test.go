package services_test

import (
	"testing"

	"LCM/internal/core/services"
)

// TestProfilAenderungWirktSofort: Entzogene Rechte dürfen nicht bis zum
// nächsten planmäßigen Abgleich weitergelten.
func TestProfilAenderungWirktSofort(t *testing.T) {
	env, server, _ := aclSyncSetup(t, false)
	syncCommands(t, env, server)
	web := profileBySlug(t, env, "web")

	env.Dialer.Reset()
	if _, err := env.Profiles.Update(web.ID, services.ProfileInput{Name: "Web"}, "admin"); err != nil {
		t.Fatal(err)
	}
	env.settle()
	env.requireRan(t, "lcm_path_acl lcm-prof-web remove ")
}
