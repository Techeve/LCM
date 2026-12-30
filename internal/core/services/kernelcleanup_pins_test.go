package services_test

import (
	"strings"
	"testing"

	"LCM/internal/core/domain"
	"LCM/internal/core/services"
	"LCM/internal/storage/repositories"
)

// noteParams liefert die Parameter aller Hinweise mit diesem Code.
func noteParams(p *services.ActionPreview, code string) []map[string]any {
	var out []map[string]any
	for _, n := range p.Notes {
		if n.Code == code {
			out = append(out, n.Params)
		}
	}
	return out
}

// TestKernelCleanupPreviewNamesPinned: Die Vorschau nennt, was wegen eines Pins
// bleibt, und führt es nicht unter den zu entfernenden Kerneln.
func TestKernelCleanupPreviewNamesPinned(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	seedKernels(t, env, id) // entfernbar: 6.1.0-11 und 6.1.0-10
	addInventory(t, env, id, "linux-headers-6.1.0-10-amd64")
	addPin(t, env, id, services.PackagePinInput{Name: "linux-headers-*", NoRemove: true})

	p := previewOf(t, env, id, services.PreviewKernelsCleanup, services.PreviewArgs{})
	removed := noteParams(p, "preview.kernel_releases")
	if len(removed) != 1 || removed[0]["releases"] != "6.1.0-11-amd64" {
		t.Errorf("zu entfernen: %v", removed)
	}
	kept := noteParams(p, "preview.kernel_pinned")
	if len(kept) != 1 || kept[0]["release"] != "6.1.0-10-amd64" ||
		kept[0]["package"] != "linux-headers-6.1.0-10-amd64" || kept[0]["pin"] != "linux-headers-*" {
		t.Errorf("behalten: %v", kept)
	}
}

// TestKernelCleanupAllPinned: Auch wenn eine Vorlage alle Kernel schützt, sagen
// Vorschau und Lauf, warum nichts entfernt wird.
func TestKernelCleanupAllPinned(t *testing.T) {
	env := newTestEnv(t)
	id := joinTestServer(t, env, "web01")
	seedKernels(t, env, id)
	if _, err := env.Servers.PinKernelPreset(repositories.ScopeAll(), id, false, "admin"); err != nil {
		t.Fatal(err)
	}

	p := previewOf(t, env, id, services.PreviewKernelsCleanup, services.PreviewArgs{})
	if got := noteParams(p, "preview.kernel_releases"); len(got) != 0 {
		t.Errorf("nichts darf als zu entfernen gelten: %v", got)
	}
	if got := noteParams(p, "preview.kernel_pinned"); len(got) != 2 {
		t.Errorf("beide Fassungen mit Grund erwartet: %v", got)
	}

	env.Dialer.Commands = nil
	job, err := env.Servers.RemoveOldKernels(repositories.ScopeAll(), id, "admin")
	if err != nil {
		t.Fatal(err)
	}
	done := waitForJob(t, env, job.ID)
	if !ranCommand(env, "linux-image-*") {
		t.Errorf("der Lauf kennt den Pin nicht: %v", strings.Join(env.Dialer.Commands, "\n"))
	}
	if done.Status != domain.JobStatusSuccess {
		t.Errorf("job: %s", done.Status)
	}
}
