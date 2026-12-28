package storage

import (
	"strings"
	"testing"
)

// Die Ausgabe eines Servers kann mit allem beginnen, auch mit dem Kennzeichen
// gepackter Werte: Sie muss lesbar bleiben.
func TestPackFieldMitKennzeichenAmAnfang(t *testing.T) {
	magic := string(zstdMagic)
	cases := map[string]string{
		"nur Kennzeichen": magic,
		"kurz":            magic + "kein Frame",
		"groß":            magic + strings.Repeat("zeile\n", 500),
		"gewöhnlich":      strings.Repeat("zeile\n", 500),
	}
	for name, value := range cases {
		t.Run(name, func(t *testing.T) {
			if got := unpackField(packField(value)); got != value {
				t.Fatalf("zurück kam %q", got)
			}
		})
	}
}

// Schon gespeicherte Rohwerte, die so beginnen, bleiben lesbar.
func TestUnpackFieldLiefertUnlesbaresUnveraendert(t *testing.T) {
	raw := string(zstdMagic) + "kein Frame"
	if got := unpackField(raw); got != raw {
		t.Fatalf("zurück kam %q", got)
	}
}
