package health

import (
	"strings"
	"testing"
	"time"
)

// TestStartBittetUmMehrZeit hält fest, dass LCM während des Starts
// wiederholt um Aufschub bittet und damit aufhört, sobald der Start fertig
// ist. Ohne die Bitte bricht systemd eine lange Update-Migration nach
// TimeoutStartSec ab, und sie beginnt bei jedem Start von vorn.
func TestStartBittetUmMehrZeit(t *testing.T) {
	_, collect := notifyListener(t)
	done := make(chan struct{})

	extendStartup(10*time.Millisecond, done)
	time.Sleep(60 * time.Millisecond)
	close(done)
	time.Sleep(20 * time.Millisecond)

	msgs := collect()
	if len(msgs) < 2 {
		t.Fatalf("erwartet mehrere Bitten um Aufschub, bekommen: %q", msgs)
	}
	for _, m := range msgs {
		if !strings.HasPrefix(m, "EXTEND_TIMEOUT_USEC=90000000\n") {
			t.Fatalf("unerwartete Meldung: %q", m)
		}
	}

	if after := collect(); len(after) != 0 {
		t.Fatalf("nach dem Start keine Bitten mehr erwartet, bekommen: %q", after)
	}
}
