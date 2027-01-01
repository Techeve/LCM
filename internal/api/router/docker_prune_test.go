package router_test

import (
	"fmt"
	"io"
	"strings"
	"testing"

	"LCM/internal/core/domain"
)

// TestDockerPruneVariantAPI: Variante aus Body bzw. Query kommt beim Dienst an;
// unbekannte Werte lehnt die API mit eigenem Code ab.
func TestDockerPruneVariantAPI(t *testing.T) {
	app, db := buildTestApp(t, 0, nil)
	token := loginToken(t, app, "admin", "test-admin-passwort")
	id := addCapabilityServer(t, db, "dock", "apt")
	if err := db.Model(&domain.Server{}).Where("id = ?", id).Update("has_docker", true).Error; err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("/api/v1/servers/%d", id)

	resp := doRequest(t, app, "POST", base+"/docker/prune", token, `{"variant":"alles"}`)
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 422 || !strings.Contains(string(body), "docker.invalid_prune_variant") {
		t.Errorf("unbekannte variante: status %d: %s", resp.StatusCode, body)
	}
	resp = doRequest(t, app, "GET", base+"/actions/docker-prune/preview?variant=dangling", token, "")
	body, _ = io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(body), "docker image prune -f") {
		t.Errorf("vorschau: status %d: %s", resp.StatusCode, body)
	}
}
