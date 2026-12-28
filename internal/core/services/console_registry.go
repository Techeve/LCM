package services

import (
	"sort"
	"sync"
	"time"
)

// OpenConsole ist eine gerade offene Konsolen-Sitzung - damit jeder sieht,
// dass auf einem Server jemand von Hand arbeitet.
type OpenConsole struct {
	ServerID uint      `json:"server_id"`
	Actor    string    `json:"actor"`
	Since    time.Time `json:"since"`
}

// consoleRegistry führt die offenen Konsolen. Nur im Speicher: Nach einem
// Neustart von LCM ist ohnehin keine mehr offen.
type consoleRegistry struct {
	mu     sync.Mutex
	nextID uint64
	open   map[uint64]consoleEntry
}

// consoleEntry ist eine offene Konsole samt dem Weg, auf dem man ihr sagt:
// Prüfe, ob du noch offen sein darfst.
type consoleEntry struct {
	OpenConsole
	recheck chan struct{}
}

func newConsoleRegistry() *consoleRegistry {
	return &consoleRegistry{open: map[uint64]consoleEntry{}}
}

// add trägt eine Sitzung ein. Sie liefert den Kanal, über den recheckAll die
// Sitzung zur Nachprüfung ruft, und die Funktion, die sie wieder austrägt
// (idempotent).
func (r *consoleRegistry) add(serverID uint, actor string) (<-chan struct{}, func()) {
	recheck := make(chan struct{}, 1)
	r.mu.Lock()
	r.nextID++
	id := r.nextID
	r.open[id] = consoleEntry{OpenConsole{ServerID: serverID, Actor: actor, Since: time.Now()}, recheck}
	r.mu.Unlock()
	var once sync.Once
	return recheck, func() {
		once.Do(func() {
			r.mu.Lock()
			delete(r.open, id)
			r.mu.Unlock()
		})
	}
}

// recheckAll ruft alle offenen Sitzungen zur Nachprüfung. Blockiert nie: Steht
// bei einer Sitzung schon ein Ruf an, deckt er diesen mit ab.
func (r *consoleRegistry) recheckAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.open {
		select {
		case c.recheck <- struct{}{}:
		default:
		}
	}
}

// list liefert die offenen Sitzungen, die älteste zuerst.
func (r *consoleRegistry) list() []OpenConsole {
	r.mu.Lock()
	out := make([]OpenConsole, 0, len(r.open))
	for _, c := range r.open {
		out = append(out, c.OpenConsole)
	}
	r.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Since.Before(out[j].Since) })
	return out
}
