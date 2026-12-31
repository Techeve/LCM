//go:build !unix

package crypto

// keepOwner: Ohne Unix-Eigentümer gibt es nichts zu übernehmen.
func keepOwner(owner, tmp string) error { return nil }

// syncDir: Ohne Unix lässt sich ein Verzeichnis nicht syncen.
func syncDir(dir string) error { return nil }
