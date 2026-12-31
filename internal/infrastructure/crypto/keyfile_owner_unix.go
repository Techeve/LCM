//go:build unix

package crypto

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// keepOwner gibt der neuen Datei den Eigentümer von owner, oder ohne sie den
// des Verzeichnisses. Dreht root den Schlüssel, muss der Dienst die Datei
// danach noch lesen können: Ohne Schlüssel startet er nicht.
func keepOwner(owner, tmp string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	info, err := os.Stat(owner)
	if err != nil {
		info, err = os.Stat(filepath.Dir(owner))
	}
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	return os.Chown(tmp, int(st.Uid), int(st.Gid))
}

// syncDir macht Umbenennungen im Verzeichnis dauerhaft.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	// Manche Dateisysteme (Netz, FUSE) kennen kein fsync auf Verzeichnissen.
	if err := d.Sync(); err != nil && !errors.Is(err, errors.ErrUnsupported) && !errors.Is(err, syscall.EINVAL) {
		return err
	}
	return nil
}
