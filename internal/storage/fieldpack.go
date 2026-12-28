package storage

import (
	"bytes"

	"github.com/klauspost/compress/zstd"
)

// Verschlüsselte Daten lassen sich nicht mehr komprimieren - sie sehen aus wie
// Zufall. Die großen Felder (Job- und SSH-Konsolen-Output) lagen deshalb
// größer in der Datenbank als ihr Klartext (Base64), und auch das Deflate im
// Backup-Archiv lief ins Leere. Komprimiert wird darum VOR dem Verschlüsseln.
//
// Als Format-Kennzeichen dient die feste Magic eines zstd-Frames (28 B5 2F FD).
// Ausgaben sind nicht zwingend Text und können auch so beginnen: Solche Werte
// werden immer gepackt, und ein Wert mit Magic, der sich nicht entpacken lässt,
// ist ein so gespeicherter Rohwert. Bestehende Werte bleiben ohne Umstellung
// lesbar.
//
// Längenhinweis: Wer Komprimieren und Verschlüsseln kombiniert, verrät über
// die Länge etwas über den Inhalt (CRIME/BREACH). Ausnutzbar ist das nur, wenn
// ein Angreifer eigenen Text neben ein Geheimnis in DASSELBE Feld bringt und
// die Länge wiederholt beobachten kann. Konsolen-Ausgaben sind bereits
// redigiert und liegen at rest - siehe docs/reference/security-model.

// packMinBytes ist die Größe, ab der sich Komprimieren lohnt. Kurze Felder
// (Namen, Hostnamen) würden durch den Frame-Kopf eher größer.
const packMinBytes = 512

// packMaxBytes begrenzt, wie groß ein entpackter Wert werden darf - Schutz
// vor einem manipulierten Wert, der beim Entpacken den Speicher füllt. Der
// größte reguläre Wert ist ein Agent-Output mit 4 MiB.
const packMaxBytes = 64 << 20

var zstdMagic = []byte{0x28, 0xb5, 0x2f, 0xfd}

var (
	zstdEncoder, _ = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))
	zstdDecoder, _ = zstd.NewReader(nil, zstd.WithDecoderConcurrency(0), zstd.WithDecoderMaxMemory(packMaxBytes))
)

// packField komprimiert einen Feldwert, wenn er groß genug ist und dadurch
// tatsächlich kleiner wird, und immer, wenn er wie ein gepackter Wert beginnt.
func packField(s string) string {
	ambiguous := isPacked(s)
	if len(s) < packMinBytes && !ambiguous {
		return s
	}
	packed := zstdEncoder.EncodeAll([]byte(s), nil)
	if len(packed) >= len(s) && !ambiguous {
		return s
	}
	return string(packed)
}

// isPacked meldet, ob ein (entschlüsselter) Wert ein komprimierter ist.
func isPacked(s string) bool {
	return len(s) >= len(zstdMagic) && bytes.Equal([]byte(s[:len(zstdMagic)]), zstdMagic)
}

// unpackField kehrt packField um; unkomprimierte Werte kommen unverändert
// zurück, auch solche, die nur wie ein gepackter Wert beginnen: Ein Fehler
// hier machte die ganze Liste unlesbar, zu der der Eintrag gehört.
func unpackField(s string) string {
	if !isPacked(s) {
		return s
	}
	plain, err := zstdDecoder.DecodeAll([]byte(s), nil)
	if err != nil {
		return s
	}
	return string(plain)
}
