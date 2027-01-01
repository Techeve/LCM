package services

import (
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"LCM/internal/core/domain"
)

// apt-Kanal-Umstellung des LCM-Hosts zwischen den drei Paketkanälen:
// Community (offen, jedes Release sofort), Beta (offen, Vorabversionen zum
// Testen) und Enterprise (zugangsgeschützt, abgehangene Releases). Läuft als
// normaler Job über den SSH-Weg auf dem selbst-registrierten LCM-Host - mit
// Protokoll, Job-Verknüpfung und Sperre wie jede andere Server-Aktion.
//
// Das Vorgehen: Zugangsdaten in apt auth.conf.d, eigene Quelle, Prüfung NUR
// gegen die neue Quelle, Rückbau bei Fehlschlag (ein laufender
// Enterprise-Zugang bleibt); die Community-Quelle bleibt,
// LCM-Pakete daraus sperrt eine Vorrang-Regel nach Suite. Die Zugangsdaten
// sind hier der instanzgebundene Zugangsschlüssel, nicht der Subscription-Key.
//
// Der Beta-Kanal ist der einfache Fall: offen, kein Zugang nötig, und er
// liegt als eigene Suite an derselben Wurzel wie der Community-Kanal. Er
// kommt deshalb NEBEN die Community-Quelle statt an ihre Stelle - apt nimmt
// dann von beiden die neuere Version. Genau das will ein Beta-Tester: die
// Vorabversion, solange sie vorne liegt, und das fertige Release, sobald es
// erscheint (Sicherheitsupdates eingeschlossen).

const (
	subAptAuthFile = "/etc/apt/auth.conf.d/lcm-enterprise.conf"
	subAptEntList  = "/etc/apt/sources.list.d/lcm-enterprise.list"
	subAptBetaList = "/etc/apt/sources.list.d/lcm-beta.list"
	// Community-Quelle in beiden Schreibweisen: setup.sh legt sie heute als
	// deb822-Datei (.sources) an, ältere Installationen haben die klassische
	// Einzeilen-Datei (.list). Wer nur eine der beiden kennt, legt die andere
	// nicht stillt - und dann laufen beide Kanäle nebeneinander.
	subAptComList    = "/etc/apt/sources.list.d/techeve.list"
	subAptComSources = "/etc/apt/sources.list.d/techeve.sources"
	// Vorrang-Regel: hält die LCM-Pakete auf dem Enterprise-Kanal, ohne die
	// Community-Quelle abzuschalten - die liefert auch andere Pakete.
	subAptPrefFile  = "/etc/apt/preferences.d/lcm-enterprise.pref"
	subAptJobEnable = "Enterprise-Paketkanal einrichten"
	subAptJobBeta   = "Beta-Paketkanal einrichten"
	subAptJobRevert = "Zurück zum Community-Paketkanal"

	// Jeder Kanal hat eine eigene Suite, die Komponente ist immer „main". Die
	// Suite ist das, woran apt (Vorrang-Regel „a=") und LCM die Kanäle
	// auseinanderhalten; Origin und Label im Release-File zählen nicht.
	// „stable" ist die alte Bezeichnung des Community-Kanals: der Server liefert
	// sie mit gleichem Inhalt weiter aus, solange alte Installationen sie noch
	// eingetragen haben.
	subAptSuiteCommunity  = "community"
	subAptSuiteLegacy     = "stable"
	subAptSuiteBeta       = "beta"
	subAptSuiteEnterprise = "enterprise"
	// Die Pakete, die aus dem Enterprise-Kanal kommen müssen. Nur lcm: lcm-agent
	// liegt nicht im Enterprise-Kanal, gesperrt käme er auf dem LCM-Host aus
	// keiner Quelle mehr.
	aptPinnedPackages = "lcm"
)

// aptChannelPaths bündelt die beteiligten apt-Dateien. Produktiv sind das die
// Konstanten oben; die Tests schieben eine Sandbox davor und führen die
// Skripte dort wirklich aus.
type aptChannelPaths struct {
	Auth         string // Zugangsdaten (auth.conf.d)
	Ent          string // Enterprise-Quelle (klassisch)
	Beta         string // Beta-Quelle (klassisch)
	ComList      string // Community-Quelle, klassisch
	ComSources   string // Community-Quelle, deb822
	Pref         string // Vorrang-Regel (preferences.d)
	KeyringGlobs string // Suchmuster für den Signaturschlüssel (Rückfall)
}

func defaultAptChannelPaths() aptChannelPaths {
	return aptChannelPaths{
		Auth:         subAptAuthFile,
		Ent:          subAptEntList,
		Beta:         subAptBetaList,
		ComList:      subAptComList,
		ComSources:   subAptComSources,
		Pref:         subAptPrefFile,
		KeyringGlobs: "/etc/apt/keyrings/techeve*.gpg /etc/apt/keyrings/techeve*.asc /usr/share/keyrings/techeve*.gpg",
	}
}

// aptPathVars setzt die Pfad-Variablen an den Anfang eines Skripts.
func (p aptChannelPaths) vars() string {
	return "AUTH=" + p.Auth + "\n" +
		"ENT=" + p.Ent + "\n" +
		"BETA=" + p.Beta + "\n" +
		"COM=" + p.ComList + "\n" +
		"COMS=" + p.ComSources + "\n" +
		"PREF=" + p.Pref + "\n"
}

// keyringSnippet sucht den Signaturschlüssel des TechEve-Repositorys. Alle
// drei Kanäle sind mit demselben Schlüssel signiert; er steht je nach Format
// der Community-Quelle in der signed-by-Option oder im Feld „Signed-By:".
// Findet sich keiner, ist das Repository nicht eingerichtet - dann bricht das
// Skript ab, statt eine unsignierte Quelle zu schreiben.
func keyringSnippet(globs string) string {
	return "KEYRING=$(sed -n 's/.*signed-by=\\([^]]*\\)\\].*/\\1/p' \"$COM\" \"$COM.disabled\" 2>/dev/null | head -1)\n" +
		"[ -n \"$KEYRING\" ] || KEYRING=$(sed -n 's/^[Ss]igned-[Bb]y:[[:space:]]*//p' \"$COMS\" 2>/dev/null | head -1)\n" +
		"[ -n \"$KEYRING\" ] || KEYRING=$(ls " + globs + " 2>/dev/null | head -1)\n" +
		"[ -n \"$KEYRING\" ] || { echo 'Signatur-Keyring nicht gefunden - ist das TechEve-Repository eingerichtet?'; exit 1; }\n"
}

// baseURLSnippet ermittelt die Wurzel des Paket-Servers aus der
// Community-Quelle des Hosts - der Beta-Kanal liegt auf demselben Server,
// nur in einer anderen Suite. Damit sind eigene Repository-Server
// mitgedacht; erst wenn sich dort nichts findet, greift die vom Dienst
// bekannte Adresse ($FALLBACK).
func baseURLSnippet() string {
	return "BASE=\n" +
		// Klassische Quelle: „deb [optionen] <URL> <suite> <komponenten>" -
		// die URL ist das erste Feld mit Schema. Jede Datei einzeln, ein
		// awk über eine fehlende Datei bricht sonst das Skript ab.
		"for f in \"$COM\" \"$COM.disabled\"; do\n" +
		"  if [ -f \"$f\" ]; then BASE=$(awk '$1==\"deb\"{for(i=2;i<=NF;i++) if($i ~ /:\\/\\//){print $i; exit}}' \"$f\" | head -1); fi\n" +
		"  if [ -n \"$BASE\" ]; then break; fi\n" +
		"done\n" +
		"[ -n \"$BASE\" ] || BASE=$(sed -n 's/^[Uu][Rr][Ii][Ss]:[[:space:]]*//p' \"$COMS\" 2>/dev/null | awk '{print $1}' | head -1)\n" +
		"[ -n \"$BASE\" ] || BASE=\"$FALLBACK\"\n" +
		"[ -n \"$BASE\" ] || { echo 'Adresse des Paket-Servers nicht ermittelbar - ist das TechEve-Repository eingerichtet?'; exit 1; }\n"
}

// comEnableSnippet schaltet eine stillgelegte Community-Quelle wieder ein.
// Ältere LCM-Versionen legten sie beim Wechsel auf Enterprise still (klassische
// Datei nach „.disabled" umbenannt, im deb822-Format „Enabled: no" gesetzt);
// heute bleibt sie aktiv und die Vorrang-Regel sperrt nur die LCM-Pakete. Der
// Snippet heilt solche Hosts: Datei zurückbenennen, die von LCM gesetzte Zeile
// „Enabled: no" entfernen. Ein vom Betreiber selbst gesetztes „Enabled: yes"
// bleibt unangetastet.
const comEnableSnippet = "if [ -e \"$COM.disabled\" ]; then mv \"$COM.disabled\" \"$COM\"; fi\n" +
	"if [ -e \"$COMS\" ]; then\n" +
	"  awk '{k=tolower($1)} k==\"enabled:\" && tolower($2)==\"no\"{next} {print}' \"$COMS\" > \"$COMS.lcmtmp\"\n" +
	"  if [ -s \"$COMS.lcmtmp\" ]; then cat \"$COMS.lcmtmp\" > \"$COMS\"; fi\n" +
	"  rm -f \"$COMS.lcmtmp\"\n" +
	"fi\n"

// Bausteine eines Abschnitts der Vorrang-Regel (als printf-Argumente): die
// LCM-Pakete aus einer Suite sperren.
const (
	aptPinFor = "'Package: " + aptPinnedPackages + "' 'Pin: release a="
	aptPinEnd = "' 'Pin-Priority: -1'"
)

// channelSeparationSnippet trennt die Kanäle per Vorrang-Regel: apt bekommt
// gesagt, dass die LCM-Pakete aus den Suites community, stable (alter Name des
// Community-Kanals) und beta nie in Frage kommen (Priorität -1). Die
// Community-Quelle bleibt dabei aktiv und liefert weiter ihre anderen Pakete -
// beim Stilllegen der ganzen Quelle wären die mit weg.
//
// Die Regel greift immer: die Suite steht im Release-File jedes Kanals und ist
// eindeutig, es braucht keine Vorprüfung am Server. Eine Community-Quelle von
// einer früheren Umstellung, die sie noch stilllegte, wird dafür zuerst wieder
// eingeschaltet.
const channelSeparationSnippet = comEnableSnippet +
	"mkdir -p \"$(dirname \"$PREF\")\"\n" +
	"printf '%s\\n' '# Von LCM verwaltet: die LCM-Pakete kommen nur aus dem Enterprise-Kanal.' " +
	"'# Die Community-Quelle bleibt fuer alle anderen Pakete nutzbar.' " +
	aptPinFor + subAptSuiteCommunity + aptPinEnd + " '' " +
	aptPinFor + subAptSuiteLegacy + aptPinEnd + " '' " +
	aptPinFor + subAptSuiteBeta + aptPinEnd + " > \"$PREF\"\n" +
	"chmod 0644 \"$PREF\"\n" +
	"echo 'Kanaltrennung per Vorrang-Regel: die Community-Quelle bleibt aktiv, liefert aber kein LCM mehr.'\n" +
	"apt-get update -qq || true\n"

// candidateSnippet ermittelt, welche lcm-Version apt jetzt nähme und aus
// welcher Quelle: CAND (Version), SRC (URL) und SUITE (Suite/Komponente).
// Leeres SRC = kein Kandidat, dann gibt es nichts zu melden.
//
// LC_ALL=C ist Pflicht: apt-cache übersetzt seine Ausgabe, und auf einem
// deutschen System heißt es „Kandidat:" und „Versionstabelle:". Gesucht wird
// die Quellzeile DIREKT unter der Kandidaten-Version in der Versionstabelle -
// die Zeile „Candidate: …" selbst steht davor und darf den Treffer nicht
// auslösen.
const candidateSnippet = "CAND=$(LC_ALL=C apt-cache policy lcm 2>/dev/null | sed -n 's/^ *Candidate: *//p' | head -1)\n" +
	"LINE=$(LC_ALL=C apt-cache policy lcm 2>/dev/null | awk -v v=\"$CAND\" '" +
	"/Version table:/ {t=1; next} " +
	"t && !f && $0 ~ (\"(^| )\" v \"( |$)\") {f=1; next} " +
	"f {if ($0 ~ /:\\/\\//) print $2, $3; exit}')\n" +
	"SRC=${LINE%% *}\n" +
	"SUITE=${LINE#* }\n"

// channelProofSnippet ist die Gegenprobe für den Enterprise-Kanal: aus
// welcher Suite käme lcm jetzt? Das ist die Frage, um die es geht - schärfer
// als „ist die Community-Quelle weg". Gemessen wird an der Suite, nicht an
// der Adresse: sie ist je Kanal eindeutig.
const channelProofSnippet = candidateSnippet +
	"if [ -n \"$SRC\" ]; then\n" +
	"  case \"$SUITE\" in\n" +
	"    " + subAptSuiteEnterprise + "/*) echo \"Gegenprobe: lcm $CAND kommt aus dem Enterprise-Kanal ($SRC).\" ;;\n" +
	"    *) echo \"WARNUNG: lcm $CAND käme weiterhin aus $SRC $SUITE statt aus dem Enterprise-Kanal - bitte die apt-Quellen des LCM-Hosts prüfen.\" ;;\n" +
	"  esac\n" +
	"fi\n"

// betaProofSnippet ist die Gegenprobe für den Beta-Kanal. Sie warnt bewusst
// NICHT, wenn der Kandidat aus der Community-Quelle kommt: beide Quellen sind
// aktiv, und solange im Beta-Kanal nichts Neueres liegt, ist das fertige
// Release die richtige Antwort. Gesagt werden muss es trotzdem - sonst sucht
// jemand nach einer Vorabversion, die es gerade nicht gibt.
const betaProofSnippet = candidateSnippet +
	"if [ -n \"$SRC\" ]; then\n" +
	"  case \"$SUITE\" in\n" +
	"    " + subAptSuiteBeta + "/*) echo \"Gegenprobe: lcm $CAND kommt aus dem Beta-Kanal ($SRC $SUITE).\" ;;\n" +
	"    *) echo \"Hinweis: die Beta-Quelle ist eingerichtet, die neueste Version kommt derzeit aber aus $SRC $SUITE (lcm $CAND) - im Beta-Kanal liegt gerade keine neuere Vorabversion.\" ;;\n" +
	"  esac\n" +
	"fi\n"

// Die drei Umstell-Skripte gibt es einmal, als Rumpf mit Shell-Variablen
// statt eingesetzter Werte. Im Voll-Modus setzt LCM die Variablen vor den
// Rumpf (…Script), im eingeschränkten Modus trägt der Helper denselben Rumpf
// und setzt sie aus seinen geprüften Parametern (host-apt-channel,
// lcm-helper.sh). So können beide Wege nicht auseinanderlaufen.

// enterpriseChannelScript baut das Umstell-Skript. login ist die Instanz-ID
// (UUID), repoURL kommt vom Dienst (https://repo.techeve.de/enterprise/lcm,
// Suite enterprise). Beide werden quotiert. Den Zugangsschlüssel liest das
// Skript von stdin (rootSecretCmd).
func enterpriseChannelScript(repoURL, login string) string {
	return enterpriseChannelScriptIn(defaultAptChannelPaths(), repoURL, login)
}

func enterpriseChannelScriptIn(p aptChannelPaths, repoURL, login string) string {
	return "REPO=" + shellQuote(repoURL) + "\nLOGIN=" + shellQuote(login) + "\n" +
		p.vars() + enterpriseChannelBody(p)
}

// enterpriseChannelStep ist die Umstellung für den Modus des Hosts. Ein
// veralteter Helper erwartet den Schlüssel als Argument, deshalb wird im
// eingeschränkten Modus zuerst sein Stand geprüft.
func enterpriseChannelStep(host *domain.Server, repoURL, login string) string {
	if !host.RestrictedSudo {
		return enterpriseChannelScript(repoURL, login)
	}
	return helperCurrentStep(true) + "\n" + pipeSecret(helperCmd("host-apt-channel", "enterprise", repoURL, login))
}

// keepEnterpriseSnippet sichert einen laufenden Enterprise-Zugang: Scheitert ein
// erneuter Wechsel, kommt er zurück, statt abgebaut zu werden. apt liest die
// Sicherungen wegen der Endung nicht, „cp -p" behält die Rechte der
// Zugangsdatei, und jeder Ausgang, auch ein Signal, räumt sie weg. Erst wenn
// beide vollständig sind, ersetzt die Rücknahme das Wegräumen.
const keepEnterpriseSnippet = "PREV=\n" +
	"if [ -f \"$AUTH\" ] && [ -f \"$ENT\" ]; then\n" +
	"  PREV=1\n" +
	"  trap 'rm -f \"$AUTH.lcm-prev\" \"$ENT.lcm-prev\"' EXIT\n" +
	"  trap 'exit 1' HUP INT PIPE TERM\n" +
	"  cp -p \"$AUTH\" \"$AUTH.lcm-prev\"\n" +
	"  cp -p \"$ENT\" \"$ENT.lcm-prev\"\n" +
	"  trap 'mv -f \"$AUTH.lcm-prev\" \"$AUTH\"; mv -f \"$ENT.lcm-prev\" \"$ENT\"' EXIT\n" +
	"fi\n"

// dropEnterpriseBackupSnippet verwirft die Sicherung nach bestandener Prüfung.
const dropEnterpriseBackupSnippet = "trap - EXIT HUP INT PIPE TERM\n" +
	"rm -f \"$AUTH.lcm-prev\" \"$ENT.lcm-prev\"\n"

// enterpriseChannelBody erwartet $REPO, $LOGIN und in $LCM_LINE den
// Zugangsschlüssel.
func enterpriseChannelBody(p aptChannelPaths) string {
	return "set -e\n" +
		// Signatur-Keyring aus der Community-Quelle übernehmen - alle Kanäle
		// sind mit demselben Schlüssel signiert.
		keyringSnippet(p.KeyringGlobs) +
		"umask 077\n" +
		"mkdir -p \"$(dirname \"$AUTH\")\"\n" +
		keepEnterpriseSnippet +
		"printf 'machine %s\\nlogin %s\\npassword %s\\n' \"$REPO\" \"$LOGIN\" \"$LCM_LINE\" > \"$AUTH\"\n" +
		"chmod 0600 \"$AUTH\"\n" +
		"printf 'deb [signed-by=%s] %s " + subAptSuiteEnterprise + " main\\n' \"$KEYRING\" \"$REPO\" > \"$ENT\"\n" +
		// Prüfung NUR gegen die neue Quelle - ein falscher Schlüssel muss
		// laut scheitern und rückgebaut werden, nicht im Rauschen eines
		// vollen apt-get update untergehen.
		"if ! apt-get update -qq -o Dir::Etc::sourcelist=\"sources.list.d/$(basename \"$ENT\")\" -o Dir::Etc::sourceparts=\"-\" -o APT::Get::List-Cleanup=\"0\"; then\n" +
		"  if [ -n \"$PREV\" ]; then\n" +
		"    echo 'Die Prüfung ist fehlgeschlagen (Zugang abgelehnt oder Server nicht erreichbar) - dein bisheriger Enterprise-Zugang bleibt bestehen.'\n" +
		"    exit 1\n" +
		"  fi\n" +
		"  rm -f \"$AUTH\" \"$ENT\" \"$PREF\"\n" +
		comEnableSnippet +
		"  echo 'Enterprise-Kanal NICHT eingerichtet - Zugang abgelehnt; Community-Quelle wiederhergestellt.'\n" +
		"  exit 1\n" +
		"fi\n" +
		dropEnterpriseBackupSnippet +
		// Eine Beta-Quelle von früher muss weg: sie ist offen und läge
		// versionsmäßig vor dem abgehangenen Kanal - der Enterprise-Wechsel
		// wäre damit hinfällig. Erst nach der bestandenen Prüfung, damit der
		// Rückbau oben nichts anfassen muss.
		"rm -f \"$BETA\"\n" +
		// Erst jetzt trennen: beide Kanäle zugleich wären sinnlos, apt nähme
		// immer die höhere Version - und die kommt früher oder später aus
		// dem freien Kanal.
		channelSeparationSnippet +
		channelProofSnippet +
		"echo 'Enterprise-Paketkanal aktiv - Updates kommen ab jetzt aus dem abgehangenen Kanal.'\n"
}

// betaChannelScript baut die Umstellung auf den Beta-Kanal. Der ist offen -
// es gibt hier weder Zugangsdaten noch eine Vorrang-Regel: die Beta-Quelle
// kommt NEBEN die Community-Quelle, apt nimmt von beiden die neuere Version.
// fallbackBase ist die Adresse des Paket-Servers für den Fall, dass sich aus
// den Quellen des Hosts keine ermitteln lässt.
func betaChannelScript(fallbackBase string) string {
	return betaChannelScriptIn(defaultAptChannelPaths(), fallbackBase)
}

func betaChannelScriptIn(p aptChannelPaths, fallbackBase string) string {
	return "FALLBACK=" + shellQuote(fallbackBase) + "\n" + p.vars() + betaChannelBody(p)
}

// betaChannelBody erwartet $FALLBACK.
func betaChannelBody(p aptChannelPaths) string {
	return "set -e\n" +
		// Die Community-Quelle gehört im Beta-Kanal wieder eingeschaltet:
		// sie kann von einer früheren Enterprise-Umstellung stillgelegt sein,
		// und ohne sie fehlten dem Host das fertige Release und alle anderen
		// Pakete des Servers.
		comEnableSnippet +
		"if [ ! -e \"$COM\" ] && [ ! -e \"$COMS\" ]; then echo 'Hinweis: auf diesem Host ist keine Community-Paketquelle eingerichtet - dann liefert allein die Beta-Suite LCM-Pakete, fertige Releases kämen erst nach dem Rückweg auf den Community-Kanal.'; fi\n" +
		keyringSnippet(p.KeyringGlobs) +
		baseURLSnippet() +
		"umask 022\n" +
		"printf 'deb [signed-by=%s] %s " + subAptSuiteBeta + " main\\n' \"$KEYRING\" \"$BASE\" > \"$BETA\"\n" +
		"chmod 0644 \"$BETA\"\n" +
		// Prüfung NUR gegen die neue Quelle: kennt der Server die Beta-Suite
		// nicht, muss das laut scheitern und zurückgebaut werden, statt im
		// Rauschen eines vollen apt-get update unterzugehen.
		"if ! apt-get update -qq -o Dir::Etc::sourcelist=\"sources.list.d/$(basename \"$BETA\")\" -o Dir::Etc::sourceparts=\"-\" -o APT::Get::List-Cleanup=\"0\"; then\n" +
		"  rm -f \"$BETA\"\n" +
		"  echo \"Beta-Kanal NICHT eingerichtet - die Beta-Quelle ($BASE " + subAptSuiteBeta + ") ist nicht erreichbar; es bleibt beim bisherigen Kanal.\"\n" +
		"  exit 1\n" +
		"fi\n" +
		// Enterprise-Reste weg: Zugangsdaten, Quelle und vor allem die
		// Vorrang-Regel - die hält lcm sonst von Community UND Beta fern.
		"rm -f \"$AUTH\" \"$ENT\" \"$PREF\"\n" +
		"apt-get update -qq || true\n" +
		betaProofSnippet +
		"echo 'Beta-Paketkanal aktiv - ab jetzt kommen auch Vorabversionen von LCM.'\n"
}

// communityRevertScript baut den Rückweg. Er lässt die Maschine nie ohne
// Paketquelle zurück: fehlt die Community-Quelle in jeder Schreibweise,
// bleiben die Quellen der anderen Kanäle bestehen und der Job scheitert mit
// Klartext.
func communityRevertScript() string {
	return communityRevertScriptIn(defaultAptChannelPaths())
}

func communityRevertScriptIn(p aptChannelPaths) string {
	return p.vars() + communityRevertBody()
}

func communityRevertBody() string {
	return "set -e\n" +
		"if [ ! -e \"$COM\" ] && [ ! -e \"$COM.disabled\" ] && [ ! -e \"$COMS\" ]; then\n" +
		"  echo 'Community-Quelle nicht gefunden - Umstellung abgebrochen, die bisherige Quelle bleibt aktiv (sonst stünde der Server ohne LCM-Paketquelle da).'\n" +
		"  exit 1\n" +
		"fi\n" +
		comEnableSnippet +
		// Die Vorrang-Regel muss mit weg: sie hielte lcm sonst weiterhin vom
		// Community-Kanal fern - der Server bekäme nie wieder ein Update.
		// Die Beta-Quelle ebenso, sonst lieferte sie weiter Vorabversionen.
		"rm -f \"$AUTH\" \"$ENT\" \"$PREF\" \"$BETA\"\n" +
		"apt-get update -qq || true\n" +
		"echo 'Community-Paketkanal wieder aktiv.'\n"
}

// lcmHostAptServer sucht den selbst-registrierten LCM-Host mit apt -
// das Ziel der Kanal-Umstellung. nil = nicht vorhanden/kein apt.
func (s *SubscriptionService) lcmHostAptServer() *domain.Server {
	host := LcmHostServer(s.servers)
	if host == nil || host.PackageManager != "apt" {
		return nil
	}
	return host
}

// ErrAptSwitchUnavailable: keine apt-Umstellung möglich (kein LCM-Host mit
// apt in der Verwaltung oder Runner nicht verdrahtet).
var ErrAptSwitchUnavailable = errors.New("apt-Umstellung nicht verfügbar: der LCM-Host ist nicht als apt-Server in der Verwaltung (Selbst-Registrierung prüfen)")

// ErrUnknownAptChannel: unbekannter Kanalname.
var ErrUnknownAptChannel = errors.New("unbekannter Paketkanal (community, beta oder enterprise)")

// SetAptChannel stellt den LCM-Host auf einen der drei Paketkanäle um. Nur
// der Enterprise-Kanal verlangt eine aktive Subscription - Community und Beta
// sind offen und stehen jeder Installation offen. Läuft als Job; der
// gespeicherte Kanal wird erst nach ERFOLGREICHEM Job nachgezogen, nicht
// beim Start.
func (s *SubscriptionService) SetAptChannel(channel, actor string) (*domain.Job, error) {
	if !domain.ValidAptChannel(channel) {
		return nil, ErrUnknownAptChannel
	}
	host := s.lcmHostAptServer()
	if s.runLcmHostScript == nil || host == nil {
		return nil, ErrAptSwitchUnavailable
	}
	settings, err := s.settings.Get()
	if err != nil {
		return nil, err
	}
	if err := s.checkChannelSwitch(settings, channel); err != nil {
		return nil, err
	}

	var name, script, secret string
	switch channel {
	case domain.AptChannelEnterprise:
		if !settings.SubscriptionConfigured() {
			return nil, ErrNoSubscription
		}
		if settings.SubscriptionStatus != "active" {
			return nil, fmt.Errorf("die Subscription ist nicht aktiv (%s) - erst prüfen bzw. verlängern", settings.SubscriptionStatus)
		}
		accessKey, err := s.cipher.DecryptString(settings.SubscriptionAccessKeyEnc)
		if err != nil {
			return nil, fmt.Errorf("zugangsschlüssel entschlüsseln: %w", err)
		}
		repoURL := strings.TrimSpace(settings.SubscriptionRepoURL)
		if repoURL == "" {
			return nil, errors.New("keine Repository-Adresse gespeichert - Subscription neu aktivieren")
		}
		// Der Zugangsschlüssel geht über stdin, nie als Argument.
		name, script, secret = subAptJobEnable, enterpriseChannelStep(host, repoURL, settings.InstanceID), accessKey
	case domain.AptChannelBeta:
		base := s.serviceURL()
		name, script = subAptJobBeta, hostScript(host, betaChannelScript(base), "host-apt-channel", "beta", base)
	default:
		name, script = subAptJobRevert, hostScript(host, communityRevertScript(), "host-apt-channel", "community")
	}

	return s.runChannelJob(name, script, secret, channel, actor, nil)
}

// runChannelJob startet das Umstell-Skript auf dem LCM-Host. Gespeichert wird
// der Kanal erst nach erfolgreichem Job. done wird, sofern gesetzt, am Job-Ende
// gerufen - nicht aber, wenn der Job gar nicht erst startet.
func (s *SubscriptionService) runChannelJob(name, script, secret, channel, actor string, done func()) (*domain.Job, error) {
	job, err := s.runLcmHostScript(name, script, secret, actor, func(ok bool) {
		if done != nil {
			defer done()
		}
		if ok {
			s.saveAptChannel(channel, actor) // ein Fehlschlag ändert den Kanal nicht
		}
	})
	if err != nil {
		return nil, err
	}
	s.audit.Log(actor, "subscription.apt-channel", "settings", 1, "channel="+channel)
	return job, nil
}

// saveAptChannel hält den Kanal eines gelungenen Umstell-Jobs fest. Endete der
// Zugang, während die Enterprise-Umstellung lief, geht es gleich wieder zurück.
func (s *SubscriptionService) saveAptChannel(channel, actor string) {
	if err := s.settings.UpdateFields(map[string]any{"subscription_apt_channel": channel}); err != nil {
		slog.Warn("subscription apt channel could not be saved", "error", err)
		return
	}
	if channel == domain.AptChannelEnterprise {
		s.leaveEnterpriseChannel(actor)
	}
}

// adoptEnterpriseChannel trägt einen Wechsel auf Enterprise nach, dessen Ende
// LCM nicht erlebt hat, weil es währenddessen neu startete. Beleg ist die
// Vorrang-Regel auf diesem Rechner: Das Skript schreibt sie erst nach der
// bestandenen Prüfung, und jeder andere Kanalwechsel entfernt sie. Umgekehrt
// gilt das nicht, ältere Installationen haben Enterprise ohne die Regel. Ohne
// Zugang bleibt alles, wie es ist: Eine Regel aus anderer Herkunft löste sonst
// von selbst den Rückweg aus.
func (s *SubscriptionService) adoptEnterpriseChannel() {
	if _, err := os.Stat(s.aptPrefFile); err != nil {
		return
	}
	settings, err := s.settings.Get()
	if err != nil || settings.SubscriptionAptChannel == domain.AptChannelEnterprise || subscriptionAccessEnded(settings) {
		return
	}
	// Ein laufender Rückstell-Job entfernt die Regel gerade selbst.
	if s.reverting.Load() {
		return
	}
	s.saveAptChannel(domain.AptChannelEnterprise, "system")
}

// subscriptionAccessEnded meldet, ob der Zugang sicher beendet ist. Bei
// „unreachable" oder unbekanntem Status ist der Vertragsstand unbekannt, nicht
// schlecht.
func subscriptionAccessEnded(settings *domain.GlobalSettings) bool {
	status := settings.SubscriptionStatus
	return !settings.SubscriptionConfigured() || status == "expired" || status == "revoked"
}

// leaveEnterpriseChannel stellt den LCM-Host zurück auf den Community-Kanal,
// wenn er am Enterprise-Kanal hängt und der Zugang beendet ist: Die Vorrang-Regel
// sperrte sonst jedes LCM-Update aus. Scheitert Start oder Job, bleibt der Kanal
// auf Enterprise stehen und die nächste Tagesprüfung versucht es erneut.
func (s *SubscriptionService) leaveEnterpriseChannel(actor string) {
	settings, err := s.settings.Get()
	if err != nil || settings.SubscriptionAptChannel != domain.AptChannelEnterprise || !subscriptionAccessEnded(settings) {
		return
	}
	host := s.lcmHostAptServer()
	if s.runLcmHostScript == nil || host == nil {
		slog.Warn("package channel of the LCM host could not be reset to community - switch it by hand")
		return
	}
	// Anlässe gibt es mehrere, ein laufender Rückstell-Job genügt.
	if !s.reverting.CompareAndSwap(false, true) {
		return
	}
	finished := func() { s.reverting.Store(false) }
	script := hostScript(host, communityRevertScript(), "host-apt-channel", "community")
	if _, err := s.runChannelJob(subAptJobRevert, script, "", domain.AptChannelCommunity, cmp.Or(actor, "system"), finished); err != nil {
		finished()
		slog.Warn("package channel of the LCM host could not be reset to community", "error", err)
	}
}
