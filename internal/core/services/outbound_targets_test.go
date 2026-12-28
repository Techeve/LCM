package services_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/infrastructure/netguard"
	"LCM/internal/storage/repositories"
)

// Die Quelle für die neueste Version darf im eigenen Netz liegen, aber nie auf
// dem LCM-Rechner.
func TestVersionsquelleNichtAufDemLcmRechner(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("v1.2.3"))
	}))
	defer srv.Close()

	_, err := services.NewLatestChecker().Check(context.Background(), "url:"+srv.URL, "")
	if !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("erwartet ErrBlocked, bekam %v", err)
	}
}

// Die Registry nennt der verwaltete Server: Trivy verbindet nicht zum
// LCM-Rechner oder zu Link-Local, ein Registry im eigenen Netz bleibt.
func TestImageScanNurZuErlaubtenRegistries(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	repo := repositories.NewServerRepository(env.DB())
	if err := repo.ReplaceDockerImages(id, []domain.DockerImage{
		{Repository: "127.0.0.1:9000/app", Tag: "1", RepoDigest: "sha256:a", InUse: true},
		{Repository: "localhost:5000/app", Tag: "1", RepoDigest: "sha256:b", InUse: true},
		{Repository: "169.254.169.254/app", Tag: "1", RepoDigest: "sha256:c", InUse: true},
		{Repository: "10.0.0.20:5000/app", Tag: "1", RepoDigest: "sha256:d", InUse: true},
		{Repository: "nginx", Tag: "1.25", RepoDigest: "sha256:e", InUse: true},
	}); err != nil {
		t.Fatal(err)
	}

	env.Executor.RunDockerCheck("test")

	got := map[string]bool{}
	for _, ref := range env.Scanner.ImageCalls {
		got[ref] = true
	}
	if len(got) != 2 || !got["10.0.0.20:5000/app@sha256:d"] || !got["nginx@sha256:e"] {
		t.Errorf("gescannt wurde %v", env.Scanner.ImageCalls)
	}
}
