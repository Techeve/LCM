package services

import (
	"errors"
	"time"

	"LCM/internal/cron"
)

// MinScheduleGap ist der kleinste Abstand zwischen zwei Läufen eines
// Zeitplans. Fünf Felder können nicht dichter sein, „@every" schon - und ein
// Sekundentakt erzeugte ununterbrochen Jobs. Variabel nur für Tests, die auf
// einen Lauf warten.
var MinScheduleGap = time.Minute

// ErrCronTooFrequent: Der eingegebene Takt liegt unter der Untergrenze.
var ErrCronTooFrequent = errors.New("zwischen zwei läufen eines zeitplans muss mindestens eine minute liegen")

// checkCronInput prüft einen neu eingegebenen Ausdruck: lesbar, mit mindestens
// einem Termin und nicht dichter als die Untergrenze.
func checkCronInput(expr string) error {
	sched, err := cron.Parse(expr)
	if err != nil {
		return err
	}
	if delay, ok := cron.Delay(sched); ok && delay < MinScheduleGap {
		return ErrCronTooFrequent
	}
	if sched.Next(time.Now()).IsZero() {
		return errors.New("der ausdruck trifft nie")
	}
	return nil
}

// parseStoredSchedule liest einen gespeicherten Ausdruck so, wie er läuft:
// „@every" nie dichter als die Untergrenze (ältere Fassungen haben das
// angenommen) und an der Uhr statt am letzten Neuaufbau des Schedulers.
func parseStoredSchedule(expr string) (cron.Schedule, error) {
	sched, err := cron.Parse(expr)
	if err != nil {
		return nil, err
	}
	if delay, ok := cron.Delay(sched); ok {
		return cron.OnClock(max(delay, MinScheduleGap)), nil
	}
	return sched, nil
}
