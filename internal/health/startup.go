package health

import (
	"strconv"
	"sync"
	"time"

	"LCM/internal/safego"
)

// Der Start von LCM kann länger dauern als TimeoutStartSec der Unit: Eine
// Update-Migration über eine große Datenbank braucht auf langsamen Platten
// Minuten. systemd bricht den Start dann ab, die Migration wird
// zurückgerollt und beginnt beim nächsten Start von vorn - LCM kommt nie hoch.
//
// Deshalb bittet LCM während des Starts regelmäßig um mehr Zeit
// (EXTEND_TIMEOUT_USEC, systemd ab 236). Jede Bitte gilt startupExtendBy ab
// ihrem Eingang; bleibt sie aus, greift wieder die normale Frist. Mit READY=1
// endet das Hinhalten.
const (
	startupExtendEvery = 30 * time.Second
	startupExtendBy    = 90 * time.Second
)

var (
	startupDone     = make(chan struct{})
	startupDoneOnce sync.Once
)

// ExtendStartup hält systemd hin, bis NotifyReady den Start abschließt.
// Ohne systemd (NOTIFY_SOCKET leer) ist der Aufruf wirkungslos.
func ExtendStartup() {
	extendStartup(startupExtendEvery, startupDone)
}

func extendStartup(every time.Duration, done <-chan struct{}) {
	safego.Go("startup-extend", func() {
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			notifyExtendStartup()
			select {
			case <-done:
				return
			case <-ticker.C:
			}
		}
	})
}

func notifyExtendStartup() {
	usec := strconv.FormatInt(startupExtendBy.Microseconds(), 10)
	notify("EXTEND_TIMEOUT_USEC=" + usec + "\nSTATUS=Starting (database checks and migrations)")
}

// endStartup beendet das Hinhalten; mehrfacher Aufruf ist harmlos.
func endStartup() {
	startupDoneOnce.Do(func() { close(startupDone) })
}
