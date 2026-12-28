package services

import (
	"context"
	"errors"
	"runtime"
	"time"
)

// Obergrenze der gleichzeitigen Passwortprüfungen bei der Anmeldung. Jede
// belegt mit Argon2id 64 MiB; ohne Grenze könnten viele gleichzeitige
// Anmeldungen den Dienst um seinen Speicher bringen.

// ErrPasswordBusy: Gerade laufen so viele Passwortprüfungen, wie LCM
// gleichzeitig rechnet.
var ErrPasswordBusy = errors.New("zu viele gleichzeitige passwortprüfungen, bitte gleich noch einmal versuchen")

// derivationWait: So lange wartet eine Prüfung höchstens auf einen Platz.
const derivationWait = 2 * time.Second

// PasswordBusyRetrySeconds ist der Wert für Retry-After bei ErrPasswordBusy.
const PasswordBusyRetrySeconds = 1

type derivationLimit struct {
	slots chan struct{}
	wait  time.Duration
}

var passwordDerivations = derivationLimit{make(chan struct{}, runtime.GOMAXPROCS(0)), derivationWait}

// WithPasswordSlot führt fn aus, sobald ein Platz frei ist. Wird bis zum Ende
// der Wartezeit keiner frei, kommt ErrPasswordBusy und fn läuft nicht.
func WithPasswordSlot(ctx context.Context, fn func()) error {
	timer := time.NewTimer(passwordDerivations.wait)
	defer timer.Stop()
	select {
	case passwordDerivations.slots <- struct{}{}:
	case <-timer.C:
		return ErrPasswordBusy
	case <-ctx.Done():
		return errors.Join(ErrPasswordBusy, ctx.Err())
	}
	defer func() { <-passwordDerivations.slots }()
	fn()
	return nil
}
