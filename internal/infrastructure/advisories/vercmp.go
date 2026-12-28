package advisories

import "strings"

// Versionsvergleich für Distributions-Pakete.
//
// Warum das hier überhaupt steht: Die Online-Abfrage bei OSV nimmt einem
// diese Arbeit ab - man schickt eine Version, man bekommt die Treffer. Die
// lokale Kopie liefert dagegen nur rohe Versionsspannen ("betroffen bis
// 1.2.3-4"), und ob die installierte Version darunter fällt, muss LCM selbst
// entscheiden.
//
// Naive Vergleiche (String, SemVer, Zahlen splitten) sind hier alle falsch,
// und zwar auf die gefährliche Art: Sie liefern ein Ergebnis, das meistens
// stimmt. "1.10" ist größer als "1.9", "1.0~rc1" ist KLEINER als "1.0", und
// "2:1.0" schlägt "1:9.9". Wer das übergeht, erklärt einen verwundbaren
// Server für sauber.
//
// Umgesetzt sind die Algorithmen der Paketverwaltungen selbst: dpkg
// (deb-version(7)) und rpm (rpmvercmp).

// compareDeb vergleicht zwei Debian-Versionen: -1, 0 oder 1.
//
// Aufbau: [epoche:]upstream[-revision]. Die Epoche schlägt alles andere -
// sie existiert genau dafür, eine Versionsfolge zurücksetzen zu können.
func compareDeb(a, b string) int {
	epochA, restA := splitEpoch(a)
	epochB, restB := splitEpoch(b)
	if epochA != epochB {
		return sign(epochA - epochB)
	}
	upA, revA := splitRevision(restA)
	upB, revB := splitRevision(restB)
	if c := compareDebPart(upA, upB); c != 0 {
		return c
	}
	return compareDebPart(revA, revB)
}

// splitEpoch trennt die Epoche ab (fehlt sie, ist sie 0).
func splitEpoch(v string) (int, string) {
	i := strings.IndexByte(v, ':')
	if i < 0 {
		return 0, v
	}
	n, ok := atoiSafe(v[:i])
	if !ok {
		return 0, v
	}
	return n, v[i+1:]
}

// splitRevision trennt die Debian-Revision am LETZTEN Bindestrich ab - der
// Upstream-Teil darf selbst Bindestriche enthalten.
func splitRevision(v string) (upstream, revision string) {
	i := strings.LastIndexByte(v, '-')
	if i < 0 {
		return v, ""
	}
	return v[:i], v[i+1:]
}

// compareDebPart vergleicht upstream- bzw. revision-Teile nach dem
// dpkg-Verfahren: abwechselnd nicht-numerische und numerische Abschnitte,
// erstere zeichenweise nach einer eigenen Ordnung, letztere als Zahl.
func compareDebPart(a, b string) int {
	for len(a) > 0 || len(b) > 0 {
		// Nicht-numerischer Abschnitt.
		i, j := 0, 0
		for i < len(a) && !isDigit(a[i]) {
			i++
		}
		for j < len(b) && !isDigit(b[j]) {
			j++
		}
		if c := compareAlpha(a[:i], b[:j]); c != 0 {
			return c
		}
		a, b = a[i:], b[j:]

		// Numerischer Abschnitt: führende Nullen sind bedeutungslos, deshalb
		// als Zahl vergleichen und nicht als Text.
		i, j = 0, 0
		for i < len(a) && isDigit(a[i]) {
			i++
		}
		for j < len(b) && isDigit(b[j]) {
			j++
		}
		if c := compareNumeric(a[:i], b[:j]); c != 0 {
			return c
		}
		a, b = a[i:], b[j:]
	}
	return 0
}

// compareAlpha vergleicht zwei nicht-numerische Abschnitte zeichenweise.
func compareAlpha(a, b string) int {
	for i := 0; i < len(a) || i < len(b); i++ {
		var ca, cb int
		if i < len(a) {
			ca = debCharOrder(a[i])
		}
		if i < len(b) {
			cb = debCharOrder(b[i])
		}
		if ca != cb {
			return sign(ca - cb)
		}
	}
	return 0
}

// debCharOrder bildet ein Zeichen auf seinen Rang ab. Die Tilde ist der
// eigentliche Grund für diese Funktion: Sie sortiert VOR dem Ende der
// Zeichenkette, damit "1.0~rc1" kleiner ist als "1.0" - genau so werden
// Vorabversionen ausgedrückt.
func debCharOrder(c byte) int {
	switch {
	case c == '~':
		return -1
	case isAlpha(c):
		return int(c)
	default:
		return int(c) + 256
	}
}

// compareNumeric vergleicht zwei Ziffernfolgen als Zahl, ohne sie zu
// konvertieren - Versionsnummern können jede Länge haben.
func compareNumeric(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return sign(len(a) - len(b))
	}
	return strings.Compare(a, b)
}

// compareRPM vergleicht zwei RPM-Versionen der Form
// [Epoche:]Version[-Release] wie rpm (rpmVersionCompare): zuerst die
// Epoche (fehlt sie, ist sie 0), dann die Version, dann das Release, jeweils
// mit rpmvercmp. Das Release beginnt nach dem letzten Bindestrich; fehlt es
// auf einer Seite, entscheidet die Version allein.
//
// Verwandt mit dpkg, aber nicht gleich: Trennzeichen werden übersprungen
// statt verglichen, und Buchstaben gelten als kleiner als Ziffern. Bis
// B3.1 verglich LCM Version und Release als einen Text; dabei galt
// 1.0-2 als neuer als 1.0.1-1, und ^ kannte der Vergleich nicht.
func compareRPM(a, b string) int {
	epochA, restA := splitEpoch(a)
	epochB, restB := splitEpoch(b)
	if epochA != epochB {
		return sign(epochA - epochB)
	}
	verA, relA, okA := splitRPMRelease(restA)
	verB, relB, okB := splitRPMRelease(restB)
	if c := rpmvercmp(verA, verB); c != 0 || !okA || !okB {
		return c
	}
	return rpmvercmp(relA, relB)
}

// splitRPMRelease trennt das Release am letzten Bindestrich ab.
func splitRPMRelease(v string) (version, release string, ok bool) {
	i := strings.LastIndexByte(v, '-')
	if i < 0 {
		return v, "", false
	}
	return v[:i], v[i+1:], true
}

// rpmvercmp ist der Vergleich eines Teils (Version oder Release) aus
// rpmio/rpmvercmp.c: Segmente aus Ziffern oder Buchstaben, dazwischen
// beliebige Trennzeichen. Die Tilde sortiert vor allem, auch vor dem Ende
// (Vorabversion); das Caret sortiert nach dem Ende, aber vor jedem weiteren
// Segment (Schnappschuss nach einer Version).
func rpmvercmp(a, b string) int {
	if a == b {
		return 0
	}
	for len(a) > 0 || len(b) > 0 {
		a, b = strings.TrimLeftFunc(a, isRPMSeparator), strings.TrimLeftFunc(b, isRPMSeparator)
		if c, done := rpmTilde(&a, &b); done {
			return c
		}
		if c, done := rpmCaret(&a, &b); done {
			return c
		}
		if a == "" || b == "" {
			break
		}
		if c, done := rpmSegment(&a, &b); done {
			return c
		}
	}
	switch {
	case a == "" && b == "":
		return 0
	case a == "":
		return -1
	}
	return 1
}

// rpmTilde behandelt die Tilde: Wer sie hat, ist kleiner; haben beide sie,
// entscheidet der Rest. done ist true, wenn das Ergebnis feststeht.
func rpmTilde(a, b *string) (int, bool) {
	ha, hb := strings.HasPrefix(*a, "~"), strings.HasPrefix(*b, "~")
	switch {
	case !ha && !hb:
		return 0, false
	case !ha:
		return 1, true
	case !hb:
		return -1, true
	}
	return rpmvercmp((*a)[1:], (*b)[1:]), true
}

// rpmCaret behandelt das Caret: Endet eine Seite, ist sie kleiner; sonst ist
// kleiner, wer das Caret hat.
func rpmCaret(a, b *string) (int, bool) {
	ha, hb := strings.HasPrefix(*a, "^"), strings.HasPrefix(*b, "^")
	switch {
	case !ha && !hb:
		return 0, false
	case *a == "":
		return -1, true
	case *b == "":
		return 1, true
	case !ha:
		return 1, true
	case !hb:
		return -1, true
	}
	return rpmvercmp((*a)[1:], (*b)[1:]), true
}

// rpmSegment vergleicht das nächste Segment aus Ziffern oder Buchstaben.
// Ziffern schlagen Buchstaben; Zahlen zählen ohne führende Nullen.
func rpmSegment(a, b *string) (int, bool) {
	numeric := isDigit((*a)[0])
	segA, restA := takeRPMSegment(*a, numeric)
	segB, restB := takeRPMSegment(*b, numeric)
	if segB == "" {
		if numeric {
			return 1, true
		}
		return -1, true
	}
	var c int
	if numeric {
		c = compareNumeric(segA, segB)
	} else {
		c = strings.Compare(segA, segB)
	}
	if c != 0 {
		return sign(c), true
	}
	*a, *b = restA, restB
	return 0, false
}

func takeRPMSegment(s string, numeric bool) (seg, rest string) {
	i := 0
	for i < len(s) && (numeric && isDigit(s[i]) || !numeric && isAlpha(s[i])) {
		i++
	}
	return s[:i], s[i:]
}

// isRPMSeparator: alles außer Buchstaben, Ziffern, ~ und ^ trennt nur.
func isRPMSeparator(r rune) bool {
	return !(r >= '0' && r <= '9') && !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && r != '~' && r != '^'
}

// CompareVersions vergleicht zwei Versionen nach dem Verfahren des jeweiligen
// Pakettyps ("deb", "rpm" oder "apk").
func CompareVersions(pkgType, a, b string) int {
	switch pkgType {
	case "rpm":
		return compareRPM(a, b)
	case "apk":
		return compareAPK(a, b)
	}
	return compareDeb(a, b)
}

// apkPreRelease schreibt die Vorab-Endungen von apk in die Tilde von dpkg um.
var apkPreRelease = strings.NewReplacer("_alpha", "~alpha", "_beta", "~beta", "_pre", "~pre", "_rc", "~rc")

// compareAPK vergleicht zwei Alpine-Versionen (1.2.3_rc1-r0). Bis auf die
// Vorab-Endungen deckt sich apk mit dpkg: "-r15" ist die Revision, und eine
// Nachfolge-Endung wie "_p1" sortiert hinter die nackte Version. Nur
// _alpha, _beta, _pre und _rc stehen VOR ihr - dpkg drückt das mit der
// Tilde aus, und die Reihenfolge alpha < beta < pre < rc ergibt sich dort
// alphabetisch.
func compareAPK(a, b string) int {
	return compareDeb(apkPreRelease.Replace(a), apkPreRelease.Replace(b))
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	default:
		return 0
	}
}

// atoiSafe wandelt eine reine Ziffernfolge; ok=false bei allem anderen.
func atoiSafe(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return 0, false
		}
		n = n*10 + int(s[i]-'0')
	}
	return n, true
}
