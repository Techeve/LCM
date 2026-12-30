//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// lockDataDir sperrt das Datenverzeichnis selbst (flock), allein oder geteilt,
// ohne zu warten. So entsteht keine Sperrdatei, die nach einem Aufruf als root
// dem Dienst im Weg läge, und der Kern löst die Sperre mit dem Prozess.
func lockDataDir(dataDir string, exclusive bool) (release func(), err error) {
	dir, err := os.Open(dataDir)
	if err != nil {
		return nil, fmt.Errorf("datenverzeichnis sperren: %w", err)
	}
	how := syscall.LOCK_SH
	if exclusive {
		how = syscall.LOCK_EX
	}
	if err := syscall.Flock(int(dir.Fd()), how|syscall.LOCK_NB); err != nil {
		_ = dir.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errDataDirLocked
		}
		return nil, fmt.Errorf("datenverzeichnis sperren: %w", err)
	}
	return func() { _ = dir.Close() }, nil
}
