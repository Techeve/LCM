---
sidebar:
  order: 21
title: Sicherheitsmodell
description: Authentifizierung, Browser-Sitzung, RBAC, API-Keys und die weiteren Härtungsmaßnahmen von LCM.
---

## Überblick

| Baustein | Technologie | Ort |
|---|---|---|
| Passwort-Hashing | argon2id (OWASP-Parameter) | `internal/core/services/auth_service.go` |
| User-Auth | Server-Sitzung (Arbeitsspeicher oder Cookie), Leerlauf 60 min, höchstens 12 h | `AuthService` + `middlewares.Authenticate` |
| Service-Auth | API-Keys (SHA-256-gehasht) | `APIKeyService` |
| Autorisierung | RBAC: User → Rollen → Permissions | `middlewares.RequirePermission` |
| Secrets | generierte `config.json` (0600) | `internal/config/config.go` |

## Passwörter: argon2id

Passwörter werden ausnahmslos mit **argon2id** gehasht (64 MiB Speicher, 4 Threads - resistent gegen GPU-Cracking). Es gibt im gesamten System keinen Ort, an dem ein Klartext-Passwort gespeichert wird. Der Login vergleicht bei unbekanntem Usernamen gegen einen Dummy-Hash, damit sich „User existiert nicht" und „Passwort falsch" zeitlich nicht unterscheiden lassen, und liefert für beide Fälle denselben Fehler (kein User-Enumeration-Leak).

## Passwort-Policy

Der Server ist die **alleinige Autorität**: jede Stelle, die ein Passwort setzt
(Benutzer anlegen, Passwort zurücksetzen, Einladungs-/Aktivierungslink,
Linux-Benutzer-Aktivierung), ruft dieselbe Funktion
`services.EnforcePasswordPolicy` auf. Die Stärkeanzeige in der Oberfläche
spiegelt diese Regeln nur für sofortiges Feedback beim Tippen - sie lässt sich
umgehen und ist bewusst **kein** Sicherheitsmerkmal.

Abgelehnt wird ein Passwort, wenn mindestens eine Regel greift:

| Regel | Begründung |
|---|---|
| kürzer als **12 Zeichen** (in Zeichen, nicht Bytes gezählt) | Untergrenze gegen Offline-Cracking |
| länger als 200 Zeichen | Missbrauch über große Request-Bodies |
| weniger als **3 Zeichenklassen** (Groß, Klein, Ziffern, Sonderzeichen) | ab 20 Zeichen genügen 2 - Länge ersetzt Komplexität (NIST SP 800-63B) |
| weniger als 6 **verschiedene** Zeichen | „AAAAbbbb1111" ist trotz Länge schwach |
| enthält **Benutzernamen, Vor-/Nachnamen oder E-Mail-Teil** | erste Kandidaten jedes gezielten Angriffs |
| wird von einem naheliegenden Begriff **dominiert** (`admin`, `passwort`, `lcm`, …) | „admin-admin-1A!" ist geraten, nicht gewählt |
| ist ein bekanntes **Standard-Passwort** | inklusive Leetspeak und angehängter Jahreszahl: `P4ssw0rt!2026` fliegt genauso auf wie `passwort` |
| enthält eine **vorhersagbare Folge** (`1234`, `abcd`, `qwertz`, `1qaz2wsx`) | vorwärts wie rückwärts geprüft |
| enthält zu viele **Wiederholungen** (`aaa`, oder ein kurzer Block `abcabcabc`) | wirkt lang, ist es aber nicht |
| beginnt/endet mit **Leerzeichen** oder enthält **Steuerzeichen** | Eingabefehler und Kopier-Artefakte |

Die Prüfung liefert **maschinenlesbare Codes** (`too_short`, `contains_identity`,
`common_password`, …). Die Oberfläche übersetzt sie zweisprachig und zeigt
konkret, was fehlt - statt einer pauschalen Ablehnung.

:::note[Bestehende Passwörter]
Die Policy greift beim **Setzen** eines Passworts. Bereits vergebene Passwörter
bleiben gültig, bis sie das nächste Mal geändert werden.
:::

## Aktivierungs- und Reset-Links

Ein Link gilt **genau einmal** und nur bis zu seinem Ablauf (Einladung
standardmäßig 48 Stunden, höchstens 30 Tage; Passwort-Reset 1 Stunde). Er setzt
ein Passwort, **entsperrt aber kein Konto**: Für gesperrte und für
Systemkonten lässt er sich nicht einlösen und wird gar nicht erst ausgestellt. Ein abgelehntes, zu schwaches
Passwort verbraucht ihn nicht.

Ein offener Link eines LCM-Kontos verfällt außerdem, sobald

- das Passwort geändert oder von einem Administrator gesetzt wird,
- das Konto gesperrt oder entsperrt wird,
- ein anderer Link desselben Kontos eingelöst wird,
- die E-Mail-Adresse des Kontos wechselt,
- ein Administrator einen neuen Link ausstellt.

Ein offener Link eines Linux-Benutzers verfällt, sobald ein neuer ausgestellt
oder einer eingelöst wird, der Benutzer gesperrt wird, seine E-Mail-Adresse
wechselt, ein SSH-Schlüssel entzogen oder der Benutzer von einem Server oder aus
einer Gruppe genommen wird. Ein gesperrter Linux-Benutzer kann keinen Link
einlösen.

„Passwort vergessen?" entwertet keine offene Einladung - sonst könnte das
jeder, der die Adresse kennt. Nach dem Entsperren braucht es einen neuen Link.
Je Konto verschickt er höchstens drei Links je Stunde (eine eben ausgestellte
Einladung zählt mit); die Antwort bleibt dabei dieselbe.

## Zwei-Faktor-Authentifizierung (TOTP)

**Im regulären Betrieb ist 2FA für Administratoren voreingestellt.** Beim
Erst-Seeding einer frischen Datenbank setzt LCM `require_2fa_roles = admin`.
Grund: das Admin-Konto verwaltet SSH-Zugänge und Root-Rechte der gesamten
Flotte - ein alleiniges Passwort ist dafür zu wenig. Die Einstellung ist unter
*Einstellungen → Sicherheit* (Karte „Anmeldung“, *Zwei-Faktor-Pflicht für*) änderbar; unbekannte Rollennamen werden dabei
**abgelehnt**, damit ein Tippfehler die Pflicht nicht lautlos aushebelt.

Im **Entwicklungs- (`--dev`) und Demo-Modus (`--demo`)** bleibt die Pflicht
bewusst aus - dort wäre sie nur ein Hindernis, und beide Modi sind nicht für den
Produktivbetrieb gedacht.

Die Einrichtung verlangt das **aktuelle Passwort** - eine erbeutete Sitzung
allein kann keinen zweiten Faktor setzen. Mit dem Einschalten enden alle
**anderen Sitzungen** des Kontos; die eigene bleibt.

Die Durchsetzung ist serverseitig und lückenlos: `middlewares.AccountRemediation`
arbeitet als Allowlist (fail-closed) und lässt ein Konto, das 2FA einrichten
muss, nur an die dafür nötigen Endpunkte. Alle Stellen, die einen TOTP-Code
prüfen - Login, 2FA-Deaktivierung, eigener Passwortwechsel - teilen sich
**denselben** kontobezogenen Brute-Force-Zähler; ein Wechsel des Endpunkts
umgeht die Sperre also nicht.

## Brute-Force-Schutz

Fehlversuche werden auf **zwei** Schlüsseln gleichzeitig gezählt:

- **pro Client-IP** (Schwelle 5) - stoppt schnelles Durchprobieren von einer Quelle.
  Bei IPv6 zählt zusätzlich das `/64` (Schwelle 15), weil ein Anschluss dort sehr viele
  Adressen hat;
- **pro Konto** (Schwelle 15) - stoppt Password-Spraying, das über viele IPs
  verteilt wird und die IP-Sperre gezielt unterläuft. Die höhere Schwelle und die
  gedeckelte Sperrdauer verhindern, dass ein Angreifer ein fremdes Konto billig
  aussperrt.

Beide Sperren wachsen exponentiell (max. 15 Minuten) und zerfallen nach 15
Minuten ohne Fehlversuch. Prüfung und Zählung laufen in **einer** Operation unter
demselben Lock - sonst könnten hunderte parallele Anfragen gemeinsam an der
Prüfung vorbeilaufen, bevor der erste Fehlversuch verbucht ist.

Auch wer schon angemeldet ist, darf sein Passwort nicht beliebig oft probieren:
Passwortwechsel, E-Mail-Änderung und 2FA-Einrichtung teilen sich je Konto einen
Zähler (Schwelle 5).

Die Client-IP wird **einmal je Anfrage** bestimmt (`middlewares.ResolveClientIP`)
und von IP-Allowlist, Anmeldesperre, Zugriffs- und Sicherheitsprotokoll
gemeinsam gelesen. Hinter einem Reverse-Proxy kommt sie aus `X-Forwarded-For` -
aber nur, wenn `trust_proxy_header` gesetzt ist **und** der Peer in
`trusted_proxies` steht (`netfilter.ProxyTrust`). Die Kopfzeile wird von rechts
gelesen: Es gilt die erste Adresse, die kein vertrauter Proxy ist. Was der
Client selbst links einträgt, zählt nicht. Eine leere Liste vertraut seit 2.0
niemandem. Ohne das wäre die Adresse
hinter einem Proxy für **alle** Clients dieselbe - fünf Fehlversuche eines
Angreifers hätten die Anmeldung der gesamten Installation gesperrt; und ohne die
Liste könnte jeder, der den Port direkt erreicht, seine Adresse selbst wählen.

Ein angenommener **TOTP-Code gilt genau einmal** (RFC 6238): derselbe Code wird
innerhalb des Prüffensters nicht ein zweites Mal akzeptiert, und nach ihm gilt
nur noch ein neuerer - auch kein früherer. Die Anmeldung sagt
das als eigener Fehler (`auth.totp_reused`), damit niemand einen richtigen Code
für falsch hält; die Fehlversuchs-Sperre zählt ihn wie einen falschen Code. Die
Challenge des zweistufigen Logins ist nach dem zweiten Schritt widerrufen. Beim Login
werden Passwörter über 1024 Bytes gar nicht erst gehasht - argon2id ist
absichtlich teuer, und der Endpunkt ist anonym erreichbar. Aus demselben Grund
rechnet die Anmeldung höchstens so viele Passwortprüfungen gleichzeitig, wie LCM
Kerne nutzt; darüber hinaus antwortet sie nach kurzem Warten mit
`auth.password_busy` (503). Das zählt nicht als Fehlversuch.

## Links in E-Mails: `public_base_url`

Links in Passwort-Reset- und Einladungs-Mails werden **ausschließlich** aus den
öffentlichen Adressen gebildet (*Einstellungen → Allgemein*), niemals aus dem
`Host`-Header des Requests. Im Adressmodus A ist das die Einstellung
`public_base_url`, in B und C die aus Name und Port abgeleitete Adresse der
Weboberfläche.

:::caution[Warum das wichtig ist]
Würde die Basis-Adresse aus dem Request stammen, könnte ein Angreifer einen
Passwort-Reset für ein **fremdes** Konto mit gefälschtem `Host`-Header anstoßen.
Das Opfer bekäme eine echte LCM-Mail - mit einem gültigen Token auf der Domain
des Angreifers. Ein Klick genügte für die vollständige Kontoübernahme.
:::

Ist `public_base_url` nicht gesetzt, fällt LCM auf die eigene Konfiguration
zurück (Schema, Host und Port des Listeners). Der Link ist dann je nach
Netzaufbau von außen möglicherweise nicht erreichbar - aber niemals
irreführend. Für den Produktivbetrieb sollte die Adresse gesetzt werden.

## Anmeldung im Browser

Die Weboberfläche meldet sich über eine **Server-Sitzung** an. Der Browser trägt
nur einen zufälligen, undurchsichtigen Wert (32 Zufallsbytes); Nutzer, Beginn und
letzte Aktivität stehen im Arbeitsspeicher des Prozesses. Ein JWT als Anmeldung gibt
es nicht, auch keinen Bearer-Login: `Authorization: Bearer` gilt an der REST-API nicht
als Anmeldung. Skripte nutzen `X-API-Key`.

Wie der Browser den Wert trägt, stellt der Betreiber unter *Einstellungen → Allgemein →
Anmeldung im Browser* ein (`browser_session_mode`). Die Frage kommt einmalig direkt nach
den Pflichtschritten der ersten Anmeldung; die Karte erklärt beide Wege.

| | Arbeitsspeicher (`memory`, Standard) | Sitzungs-Cookie (`cookie`) |
|---|---|---|
| Voraussetzung | keine | nur über HTTPS |
| Träger | Kopfzeile `X-LCM-Session`; der Wert steht nur in einer Variablen des Tabs | Cookie `__Host-lcm_session` (HttpOnly, Secure, SameSite=Strict, Path=/, ohne Domain) |
| Cookies | keine | Sitzung und `__Host-lcm_csrf` |
| CSRF | nicht nötig (ein Browser schickt die Kopfzeile nicht von selbst) | Header `X-CSRF-Token` bei jeder ändernden Anfrage |
| Neuladen, neuer Tab, Schließen | abgemeldet; beim Schließen beendet ein `keepalive`-Logout die Sitzung auf dem Server | angemeldet, gilt für alle Tabs |
| Ablauf | Leerlauf-Frist (Einstellung „Sitzungsdauer in Minuten“), spätestens nach 12 Stunden, außer die Leerlauf-Frist ist länger eingestellt | wie links |

**Der Wert gehört zu einem Weg.** Jede Sitzung trägt ihren Transport (`cookie` oder
`header`) und gilt nur darüber: Ein Cookie, das zu einer Kopfzeilen-Sitzung gehört,
ist keine Anmeldung, und umgekehrt. `Authenticate` prüft `X-API-Key`, dann
`X-LCM-Session`, dann das Cookie.

**Cookie nur mit HTTPS.** „HTTPS“ heißt: echte TLS-Verbindung, oder
`X-Forwarded-Proto: https` von einem vertrauten Proxy (`trust_proxy_header` und
`trusted_proxies`, dieselbe Regel wie für `X-Forwarded-For`). Die Einstellung auf
`cookie` lehnt der Server über HTTP mit 422 `settings.session_cookie_needs_https` ab.
Steht sie auf `cookie` und ein Login kommt trotzdem über reines HTTP (etwa weil HTTPS
abgebaut wurde), sperrt das niemanden aus: Der Login läuft als `memory`-Sitzung, ohne Cookie.
Meldet sich jemand im Modus `memory` an und der Browser schickt noch Cookies einer früheren
Cookie-Sitzung mit, löscht die Login-Antwort sie - das ist die einzige `Set-Cookie`-Zeile,
die es in dieser Variante gibt.

**Wechsel.** Beim Wechsel des Wegs enden **alle** Browser-Sitzungen aller Benutzer, auch
die des Betreibers, und offene Ereigniskanäle werden geschlossen. Das Sicherheitsprotokoll
nennt den Wechsel (`session.mode.changed`). Bleibt der Weg gleich, endet nichts.

**Pflichtschritte und Passwort.** Auch ein Passwortwechsel beendet die Sitzung (sie ist
älter als die Passwortänderung). Die Oberfläche meldet danach ab und führt zur Anmeldung;
das gilt für beide Wege. Ebenso enden die Sitzungen bei Deaktivierung und Rollenwechsel.

**WebSockets.** Der Browser kann an einem WebSocket keine Kopfzeile setzen. Der
Ereigniskanal (`GET /api/v1/events`) und die Konsole verbinden deshalb mit einer
**Einmal-Fahrkarte** (`POST /api/v1/events/ticket` bzw. `.../terminal/ticket`): 30
Sekunden gültig, genau einmal, an Benutzer und Sitzung gebunden, bei der Konsole auch an
den Server. Bei `cookie` verlangt die Konsole beim Verbinden zusätzlich das Cookie derselben
Sitzung. An die Client-Adresse ist keine Fahrkarte gebunden, sie kann zwischen IPv4 und IPv6
wechseln. Der Ereigniskanal prüft die Sitzung weiter im Takt (ohne sie
zu verlängern), begrenzt die Verbindungen je Sitzung, prüft den Origin und schließt bei
Abmeldung - für beide Wege gleich. Skripte verbinden mit `X-API-Key`. Das Zugriffsprotokoll
schwärzt den Wert von `ticket`.

**Was die Oberfläche tut, damit `memory` nicht stört:** Downloads laufen über fetch und
Blob statt über Links, das Live-Log über einen Strom per fetch statt `EventSource`.
Fehlerzustände laden Daten oder Module neu, statt die Seite neu zu laden. Eine neue
Version lädt die Seite neu; wer in `memory` angemeldet war, meldet sich dann neu an und
kommt zur selben Adresse zurück.

Die Content-Security-Policy ist streng: `script-src 'self'`, `style-src 'self'` ohne Inline-Stile, dazu Trusted Types.

## 2FA-Challenge (JWT)

Der zweite Anmeldeschritt braucht ein kurzlebiges Zwischentoken: Nach dem Passwort
liefert `POST /api/v1/auth/login` bei aktivem 2FA eine **Challenge**, ein HS256-signiertes
JWT mit dem Claim `twofa_pending`. Es autorisiert ausschließlich `POST /api/v1/auth/login/2fa`,
nie einen Zugriff, ist kurz gültig und wird mit dem Einlösen widerrufen. Die Signaturmethode
ist explizit auf HS256 festgenagelt (`jwt.WithValidMethods`), was Algorithm-Confusion verhindert.

Das Signaturmaterial wird bei jedem Prozessstart neu aus `crypto/rand` gezogen und lebt
ausschließlich im Arbeitsspeicher (`newSigningKey` in `auth_service.go`); aus ihm leitet sich
auch das CSRF-Geheimnis ab. Ein gespeichertes Geheimnis gibt es nicht.

**Rollenauflösung:** Permissions stehen **nicht** in der Sitzung. Bei jedem Request wird der
User samt Rollen/Permissions frisch aus der DB geladen - Rollenänderungen und Deaktivierungen
greifen sofort.

**Sitzungs-Invalidierung bei jedem Neustart:** Sitzungen liegen nur im Arbeitsspeicher. Jedes
(Neu-)Start beendet alle - das deckt insbesondere den Fall ab, dass eine alte Sitzung sonst
einem frisch geseedeten Admin mit derselben ID vertrauen würde (Rebuild, Prozess-Neustart,
neu angelegte Datenbank).

## RBAC: User → Rolle → Permission

```
User "alice" ──> Rolle "admin"   ──> Permissions: users:read, users:write, servers:write, ...
User "bob"   ──> Rolle "manager" ──> Permissions: servers:read, servers:write, jobs:read, ...
```

Permission-Codes sind Konstanten in `internal/core/domain/rbac.go`. Routen schützt man deklarativ:

```go
// Nur eingeloggt:
auth.Post("/2fa/setup", middlewares.RequireAuth(), authCtrl.SetupTOTP)

// Eingeloggt UND Permission:
servers.Get("/:id/storage-history", middlewares.RequirePermission(domain.PermServersRead), serverCtrl.StorageHistory)
```

`RequirePermission` antwortet 401 (nicht eingeloggt) bzw. 403 (eingeloggt, aber Recht fehlt). Die Rollenauflösung passiert im Hintergrund: `Authenticate` lädt den User mit `Preload("Roles.Permissions")`, `HasPermission` prüft dann nur noch in-memory.

**Sichtbereich:** Wer nur eigene Gruppen betreut, sieht an einem Server nur
diese Gruppen. Namen anderer Personen gibt die Gruppenansicht ohne
`users:read` bzw. `linuxusers:read` ohne Adressen und Anmeldedaten heraus. Die
Befehle eigener Aktionen liefert LCM nur mit `settings:manage` aus; sonst
erscheinen Name und Beschreibung. Job-Ausgaben und SSH-Protokolle verdecken
Passwörter und Schlüssel in gängigen Schreibweisen.

**Server entfernen** wirkt für jede Gruppe, in der der Server liegt - samt Historie und, mit Bereinigung, deren Konten. Ein Manager darf das deshalb nur, wenn er alle Gruppen des Servers verwaltet (die System-Gruppe zählt nicht); sonst bleibt es einem Administrator vorbehalten.

Die Bereinigung entfernt neben Konten und LCM-Zugang auch Reste mit Zugangsdaten
oder Verweisen auf deine Infrastruktur:

- die APT-Cache-Einstellung von LCM (`/etc/apt/apt.conf.d/02lcm-apt-cache`),
- den Zugang zu einer zentralen CrowdSec-LAPI, die in LCM eingetragen ist
  (`/etc/crowdsec/local_api_credentials.yaml`) und die Schlüssel von Bouncern, die
  direkt an ihr hängen. CrowdSec und die Bouncer, die ohne diesen Zugang nicht
  arbeiten, werden angehalten und abgeschaltet. Ein eigenständiges CrowdSec und
  eine Zentrale, die LCM nicht kennt, bleiben, wie sie sind.

Firewall-Regeln, Pakete und alle übrigen Dienste bleiben. Lässt sich etwas davon
nicht entfernen, wird der Server trotzdem entfernt, und LCM zeigt, was geblieben
ist. Alle Server melden sich mit demselben Maschinenkonto an der Zentrale an, LCM
meldet dort deshalb nichts ab. Ist einem entfernten Server nicht mehr zu trauen,
vergib an der Zentrale ein neues Passwort. Schlüssel von Bouncern löschst du dort
mit `cscli bouncers delete`.

**Linux-Benutzer der System-Gruppe** kommen auf einen Server, den jemand ohne Admin-Rolle angebunden hat, erst nach der Freigabe durch einen Admin: Diese Person hat dort root und könnte Passwörter und Schlüssel abgreifen. Das gilt erneut beim neu Verbinden mit anderem Host-Key. Ein neues Agent-Token für einen Server mit solchen Konten stellt nur ein Admin aus. Die Regeln der System-Gruppe gelten sofort (siehe [Freigabe für die System-Gruppe](/guides/linux-users/#freigabe-für-die-system-gruppe)).

**Das Recht `system:endpoints`** verwaltet die Endpunkte von LCM: erlaubte Netzbereiche je Dienst und Zertifikate (Hochladen, Entfernen, Neuladen, Let's Encrypt). Es liegt **allein bei `admin`** und gehört weder zu `settings:manage` noch zu den Rechten des Managers: Wer das ändert, bestimmt, wer LCM erreicht und wem Browser und Agenten LCM abnehmen.

**Nur `admin`, obwohl `servers:write` sonst reicht:** die Anmeldung mit dem System-SSH-Schlüssel beim Aufnehmen und Neuverbinden. Er öffnet jeden dafür vorbereiteten Server, und die Zieladresse ist frei wählbar. Ebenso eine Adresse, die auf den LCM-Server selbst zeigt (`localhost`, `127.0.0.1`, `::1` und gleichbedeutende Schreibweisen): Der Eintrag auf Port 22 gilt als LCM-Host und bekommt Aufgaben, die für die ganze Instanz wirken. Zeigen mehrere Einträge darauf, führt LCM keine davon aus, bis nur noch einer übrig ist.

**Adresse ändern:** Ohne Admin-Rolle übernimmt LCM eine neue Adresse in den Server-Einstellungen nur, wenn dort derselbe Server mit seinem bisherigen Schlüssel antwortet. Die Ablehnung sagt nicht, ob die Adresse schon woanders angelegt ist. Bei Agent-Servern trägt nur ein Admin eine Adresse ein, den SSH-Port auch ein Gruppenverwalter.

**Neue Permission einführen:**

1. Konstante in `domain/rbac.go` definieren (Konvention: `ressource:aktion`).
2. In `storage/seed.go` beschreiben und den passenden Rollen zuweisen.
3. Route damit schützen.
4. Im Frontend optional `auth.can('...')` für das UI nutzen - das ist reine Kosmetik, die echte Prüfung macht immer der Server.

## API-Keys für Service-Kommunikation

Für Prozesse ohne Browser (CI, Cron, andere Dienste) gibt es API-Keys (`X-API-Key`-Header):

- Anlegen und Widerrufen nur mit Browser-Sitzung: Ein API-Key kann keine weiteren Keys ausstellen oder entfernen.
- Erzeugung über `POST /api/v1/apikeys` (Permission `apikeys:manage`); der Klartext-Key (`lcm_…`) ist **nur in dieser einen Response** enthalten.
- Anlegen verlangt das aktuelle Passwort (`current_password`), mit derselben Fehlversuchs-Sperre wie beim Passwortwechsel: Ein Key gilt nach dem Abmelden weiter, eine Sitzung allein soll ihn deshalb nicht ausstellen.
- Gespeichert wird ausschließlich der SHA-256-Hash. Ein DB-Leak verrät keine gültigen Keys.
- Jeder Key läuft im Rechte-Kontext des erstellenden Users - RBAC gilt unverändert.
- Keys können ablaufen (`expires_in_days`) und widerrufen werden.

**Scopes:** Beim Erstellen wählt man `"scope": "read"`, `"readwrite"` (Default) oder `"mcp"`. Ein `read`-Key darf nur `GET`/`HEAD`/`OPTIONS` - jede schreibende Methode wird in der `Authenticate`-Middleware mit **403** abgelehnt, *bevor* Controller-Code läuft und zusätzlich zur RBAC-Prüfung. Damit lassen sich z.B. Monitoring-Keys ausgeben, die selbst im Admin-Kontext nichts verändern können. Eine Ausnahme beim Lesen: Ein `read`-Key lädt keine Sicherungen herunter (**403**, `auth.key_read_only_backup`), auch wenn ihn ein Admin angelegt hat - ein Archiv enthält die ganze Datenbank samt Master-Key. Liste und Status der Sicherungen bleiben lesbar. Ein `mcp`-Key ist strikt isoliert: Er funktioniert **ausschließlich** auf dem separaten MCP-Listener (siehe unten) und wird auf der regulären REST-API/UI abgewiesen. Migration 1 setzt Keys aus älteren Versionen automatisch auf `readwrite` (bisheriges Verhalten).

**Rate-Limiting:** `api_key_rate_limit_per_minute` in der config.json (Default 120, `0` = aus) begrenzt Requests **pro API-Key und Minute** (Fixed-Window, in-memory). Das Limit greift vor der Key-Validierung - auch Brute-Force mit ungültigen Keys wird gedrosselt. Bei Überschreitung: **429** mit `Retry-After`-Header. Browser-Sitzungen sind nicht betroffen. Für Multi-Instanz-Deployments gehört das Limit in den Reverse-Proxy oder einen geteilten Store.

Der Seeding-User `system` existiert für Hintergrundprozesse ohne User-Kontext; er kann sich nicht per Passwort einloggen (`IsSystem`).

## Logging & Access-Log

Der Log-Service (`internal/logging/logging.go`) basiert auf `log/slog`:

- **Level** über `log_level` in der config.json (`debug`, `info`, `warn`, `error`).
- **Debug-Modus beim Start:** `./lcm -debug` hebt das Level auf `debug`, ohne die Config zu ändern - für Entwicklung und Fehlersuche.
- **Access-Log** (`access_log: true`): jede API-Anfrage wird mit Methode, Pfad, Status, Dauer, IP und Username protokolliert; 4xx als `WARN`, 5xx als `ERROR`. Im Debug-Level zusätzlich Query-String und User-Agent.
- **Audit-Spiegel:** Jeder Audit-Eintrag (Rechtevergabe, Server-Aktionen, Einstellungen) steht zusätzlich als Journal-Zeile `audit action=… actor=…` - die Datenbank liegt auf dem Knoten, das Journal lässt sich weiterleiten (`journalctl -u lcm | grep -E "^.* (audit|security) "`, Weiterleitung per `rsyslog`/`systemd-journal-upload`).
- Es werden niemals Passwörter, Tokens oder Request-Bodies geloggt.

## CVE-Scan des Paketbestands (Trivy)

Der zentral in der DB erfasste Paketbestand aller Server wird täglich (Cron einstellbar, Default `30 2 * * *`) gegen die Trivy-Schwachstellendatenbank geprüft - **agentenlos**: pro Server wird aus den Paket-Records ein CycloneDX-SBOM erzeugt und lokal mit `trivy sbom` gescannt; die verwalteten Server werden dafür nicht kontaktiert.

- **Status-Wirkung:** kritische CVE → Ampel rot, hohe CVE → gelb (mit Insight-Begründung).
- **Graceful Degrade:** Ist Trivy auf dem LCM-Host nicht installiert, deaktiviert sich das Feature sauber (Hinweis in UI und Job-Log); alles andere läuft normal. Trivy wird separat eingerichtet (siehe Installation).
- **Alarme:** Die Alarm-Regel „Sicherheitslücken (CVE)" benachrichtigt ab einer konfigurierbaren Mindest-Schwere (siehe Einstellungen → Alarme).
- **Bekannte Grenze beim Image-Scan:** LCM prüft die Adresse einer Registry, bevor es Trivy startet, Trivy löst den Namen danach selbst noch einmal auf. Ein übernommener Server mit eigenem DNS-Namen könnte so eine Anfrage an den LCM-Host auslösen, ohne deren Antwort zu sehen.
- Code: `internal/core/services/cvescan.go` (SBOM/PURL-Bau), `internal/infrastructure/trivy/` (CLI-Anbindung).

## Eingeschränkter Modus des Management-Benutzers

Beim Onboarding (oder nachträglich über *Rechte einschränken*) lässt sich der
LCM-Benutzer von `NOPASSWD:ALL` auf eine sudoers-Whitelist umstellen:
Paketverwaltung (apt, dnf/yum, zypper, pacman, apk), Docker, ufw und der streng
validierende `lcm-helper`. Gesperrt sind damit freie Skripte, Custom-Aktionen,
SSH-2FA und das Abschotten frei gewählter Verzeichnisse.

Der Helper ist die einzige Stelle für alles, was root braucht und nicht auf der
Whitelist steht: Paketkanal des LCM-Hosts, Repositories, APT-Cache, SSH,
Benutzer, firewalld und nftables, fail2ban und CrowdSec, Paket-Pins, Neustart. Jedes
Unterkommando hat feste Parameter (Aufzählungen, IPs, Ports, URLs, Paketnamen;
Freitext nur base64-kodiert) und schreibt nur Pfade, die LCM verwaltet. Er
führt dieselben Skriptteile aus wie der Voll-Modus, damit beide Wege nicht
auseinanderlaufen. Ein Unterkommando, das ein Skript oder einen frei gewählten
Pfad entgegennähme, gibt es bewusst nicht - es wäre eine Root-Shell. Eine
bewusste Ausnahme von „keine fremden Skripte“: `crowdsec-repo` führt das
Einrichtungsskript des Herstellers von packagecloud.io als root aus, wie im
Voll-Modus. Die Adresse steht fest, der Aufrufer wählt nur `deb` oder `rpm`;
das Vertrauen liegt bei packagecloud und TLS.

**Helper-Stand.** Der Helper wird beim Einschränken geschrieben. Auf dem
LCM-Host erneuert ihn `postinstall.sh` bei jedem Paket-Update (`lcm
restricted-provision`, nur wenn der Host eingeschränkt ist); ein Fehlschlag
dabei warnt nur. Entfernte eingeschränkte Server erneuert **Neu verbinden**
mit einem Admin-Login - ein sich selbst aktualisierender Helper wäre ein freier
Root-Weg. Solange das nicht geschehen ist, zeigt die Ampel „Helper veraltet“.

**Quelle und Prüfung.** Die Vorlage des Helpers liegt als Shell-Skript in
`internal/core/services/lcm-helper.sh` und wird ins Binary eingebettet;
`lcm_helper.go` setzt die gemeinsamen Skriptteile an den Platzhaltern
`@@…@@` ein und leitet aus Vorlage und Skriptteilen den Helper-Stand ab.
Die Pipeline prüft das fertige Skript mit `sh -n` und im Job
`helper-shellcheck` mit shellcheck (POSIX sh, ab Schwere `warning`).

**Wirkungsprobe statt Annahme.** Nach dem Umschalten prüft LCM als
eingeschränkter Benutzer, ob der Helper und die Paketverwaltung des Systems
über `sudo` tatsächlich erreichbar sind. Schlägt das fehl, wird der
Voll-Modus im selben Lauf wiederhergestellt und der Fehlschlag gemeldet -
statt einen Server zu hinterlassen, dessen Kernfunktionen tot sind und dessen
Rückweg nur über die Serverkonsole führt. Dazu gehört, dass LCM den
sudo-Suchpfad (`secure_path`) selbst setzt: RHEL 10 und seine Klone liefern
`/usr/local/sbin` nicht mit, wo der Helper liegt; auf openSUSE schaltet LCM
zusätzlich `targetpw` für diesen Benutzer ab.

**Was der Modus leistet - und was nicht.** Er verkleinert die Angriffsfläche
gegen Bedienfehler und versehentliche Eingriffe und macht nachvollziehbar,
was LCM auf dem System tun darf. Er ist **kein** Schutz gegen einen
Angreifer, der den Service-Schlüssel erlangt hat:

- `apt-get`/`dpkg` führen über Hooks (`-o APT::Update::Pre-Invoke::=…`)
  beliebigen Code als root aus,
- `docker run -v /:/host …` bindet das gesamte Wirts-Dateisystem ein.

Beides ist der Zweck dieser Programme, und `sudo` kann ihre Argumente nicht
zuverlässig filtern. Ohne sie wäre der Modus funktionslos, denn Paket-Updates
und Docker sind gerade die Aktionen, die eingeschränkt weiterlaufen sollen.

Wer echten Schutz gegen einen kompromittierten Service-Zugang braucht, müsste
diese Kommandos hinter eng validierende `lcm-helper`-Unterkommandos legen
(nur bestimmte apt-Transaktionen ohne `-o`-Overrides, Docker ohne
Host-Einbindungen und ohne `--privileged`) - das beschneidet den
Funktionsumfang erheblich und ist bewusst nicht der aktuelle Stand.

## Berechtigungsprofile: die Argumente sind Teil der Regel

Ein von LCM verteilter Linux-Benutzer bekommt seine Root-Rechte über ein
**Berechtigungsprofil** (siehe [Linux-Benutzer](/guides/linux-users/)). Die
Sicherheitsgrenze ist dabei die sudoers-Whitelist, und sie steht und fällt mit
den Argumenten: `sudo` vergleicht die **komplette** Kommandozeile.

Die Eingabeprüfung weist deshalb ab, was sich nicht begrenzen lässt:

| Abgewiesen | Warum |
|---|---|
| relativer Pfad | der Suchpfad des Benutzers entschiede, welches Programm als root läuft |
| Platzhalter (`*`, `?`, `[]`) | `apt-get install *` erlaubt jedes Paket - Paketskripte laufen als root |
| Shell-Sonderzeichen, **Komma** | in sudoers **trennt** das Komma Kommandos; ein Komma schmuggelte ein zweites in dieselbe Regel |
| nacktes `systemctl`, `apt-get`, `docker`, `find`, `tar`, `rsync`, `git`, `dpkg` … | ohne feste Argumente ist jeder Aufruf erlaubt, einschließlich `systemctl edit` - ein Editor als root |

Zwei Ergänzungen setzt LCM selbst:

- **`--no-pager`** bei `systemctl` und `journalctl`. Ohne das läuft der Pager
  als root, und in `less` genügt `!sh` für eine Root-Shell - ein vermeintlich
  lesendes `status`-Kommando wäre ein vollwertiger Rechteaufstieg.
- **`sudoedit` statt Editor-Kommando.** `sudo nano /etc/…` ist faktisch eine
  Root-Shell. `sudoedit` startet den Editor als der Benutzer und schreibt die
  Datei danach als root zurück.

Programme, aus denen sich **unabhängig von den Argumenten** ein beliebiges
Kommando als root starten lässt - Shells, Interpreter, Editoren, Pager,
Startprogramme (`timeout`, `systemd-run`, der dynamische Linker), `dd`, `tee`,
`chmod` … - und Aufrufe wie `systemctl edit` oder `docker run` sind nicht verboten, verlangen aber eine ausdrückliche
Bestätigung je Regel samt Audit-Eintrag. Die Liste ist bewusst **nicht**
vollständig: Sie fängt die verbreiteten Fälle ab, die Verantwortung für die
Zusammenstellung eines Profils bleibt beim Betreiber.

Im **eingeschränkten Modus** schreibt nicht LCM die Datei, sondern der
`lcm-helper` - und der übernimmt die Spezifikation nicht blind. Er nimmt nur
genau die Zeilenform an, die LCM selbst schreibt: eigene Profilgruppe, ein
Zielbenutzer, nur `NOPASSWD:` oder `PASSWD:`, ein absoluter Pfad oder
`sudoedit <datei>`, ein Backslash nur vor einem Doppelpunkt (so verlangt es
sudoers). Abgelehnt werden `ALL` in jeder Form, Kommas, Platzhalter,
`#include`-Zeilen und jedes Programm aus derselben Liste der Root-gleichwertigen
Programme, gegen die LCM beim Speichern prüft. Danach läuft `visudo`. Ohne
diese Prüfung könnte ein kompromittiertes LCM dem eingeschränkten Service-User
über eine Profil-Datei genau die vollen Rechte zurückgeben, die der Modus
verhindern soll. Bestätigte Root-gleichwertige Regeln entfallen im
eingeschränkten Modus deshalb, mit einem Vermerk im Job-Protokoll; dasselbe
gilt für gespeicherte nackte Kommandos. Ebenso
nimmt `repo-add` keine Quelle mit `trusted`, `Trusted:` oder `allow-insecure`
an.

Ein Linux-Benutzer mit dem Profil „volle Root-Rechte" bekommt Root dagegen auch
im eingeschränkten Modus. Der Modus begrenzt den Service-Zugang von LCM, nicht
die Rechte, die LCM bewusst einem Benutzer gibt. Die Oberfläche sagt das beim
Zuweisen.

**Pfade, die Root bedeuten.** Datei- und Verzeichnisregeln dürfen keine Pfade
freigeben, über die sich Code als root starten lässt: `/etc/cron*`,
`/var/spool/cron`, `/etc/systemd`, `/run/systemd`, `/etc/pam.d`, `/etc/ld.so.*`,
`/etc/profile*`, `/etc/environment`, `/etc/sudo*`, `/etc/init.d`,
`/etc/logrotate*`, die Quellen und Konfiguration der Paketverwaltungen
(`/etc/apt`, `/etc/yum*`, `/etc/dnf`, `/etc/zypp`, `/etc/pacman*`, `/etc/apk`,
`/etc/rpm`), `/etc/kernel`, `/etc/grub.d`, `/etc/local.d`, `/etc/conf.d` und
weitere, dazu das Home des Service-Users. Für Lesen und Schreiben ist auch ein Pfad darüber gesperrt, etwa
`/var`, weil die Freigabe rekursiv bis hinunter reicht. Gespeicherte Regeln auf
inzwischen gesperrten Pfaden entfallen beim nächsten Abgleich sichtbar. Der
Helper prüft dieselbe Liste noch einmal.

**Verzeichnisrechte und SFTP im eingeschränkten Modus.** Die Zugriffsrechte der
Profile setzt und entfernt der Helper über `profile-acl`: nur für
`lcm-prof-*`-Gruppen, nur auf geprüften Pfaden und nie durch einen Symlink.
Entfernt wird mit dem Gruppennamen und vor `groupdel`, damit kein Recht an einer
frei werdenden Gruppennummer hängen bleibt. SFTP-Konten bekommen auch hier die
Shell `nologin` und über `profile-sftp` denselben Block mit
`ForceCommand internal-sftp` wie im Voll-Modus, geprüft mit `sshd -t`.

## SSH-Härtung: belegt, nicht behauptet

Die Härtung schreibt eigene Drop-ins (`60-lcm-hardening.conf` und, vor allen
fremden Drop-ins, `00-lcm-hardening.conf`) und liest
danach die **effektive** Konfiguration zurück (`sshd -T` wertet Includes und
Match-Blöcke aus). Als gehärtet gilt ein Server nur, wenn `sshd` die
Passwort-Anmeldung nachweislich als `no` meldet:

- meldet er weiterhin `yes` - etwa wegen einer eigenen Startoption des Dienstes -,
  wird das Drop-in zurückgerollt und der Fehlschlag gemeldet;
- liefert die Prüfung **gar kein Ergebnis**, gilt das ebenfalls nicht als
  Erfolg: `ssh_hardened` bleibt aus und die Antwort benennt den fehlenden
  Nachweis. Bei einer Sicherheitsfunktion ist eine unbelegte Erfolgsmeldung
  schädlicher als ein ehrlicher Fehlschlag - wer „gehärtet" liest, schaut
  nicht mehr hin.

Dieselbe Messung gilt beim **Aktualisieren** des Servers: Das vorhandene
Drop-in allein reicht nicht, `ssh_hardened` bleibt nur an, solange `sshd -T`
weiterhin `passwordauthentication no` meldet. Drop-ins wie `50-cloud-init.conf`
auf Ubuntu-Cloud-Images setzen sich nicht mehr gegen `00-lcm-hardening.conf`
durch; eine später über dem `Include` der Hauptdatei ergänzte Zeile fällt beim
nächsten Abgleich auf.

Die Konfigurationsdatei wird dabei nicht unter `/etc/ssh` vorausgesetzt:
openSUSE Leap 16 hat ein stateless `/etc` und liefert sie unter
`/usr/etc/ssh/sshd_config` aus.

## Selbstverwaltung des LCM-Hosts

Die Paketinstallation richtet den eigenen Rechner als verwalteten Server
**`lcm-host`** ein. Ohne das wären die host-spezifischen Funktionen (Trivy,
apt-cacher-ng, CrowdSec-LAPI) auf einer frischen Installation erst nach
manuellem Onboarding erreichbar.

:::caution[Was das bedeutet]
`postinstall.sh` legt dafür das Konto **`lcm-svc`** an, zunächst mit
`NOPASSWD:ALL` (`/etc/sudoers.d/lcm-svc`, Rechte 0440), und hinterlegt LCM
einen SSH-Schlüssel darauf. **Beim ersten Start beschränkt LCM das Konto auf
die sudoers-Whitelist** - Paketverwaltung, Docker, ufw und den validierenden
`lcm-helper`, dessen Unterkommandos `host-install`, `host-apt-cacher`,
`host-crowdsec-lapi`, `host-self-update` und `host-apt-channel` die
Host-Funktionen tragen. Eine
Root-Shell hat das Konto danach nicht mehr; die Wirkungsprobe und der Rückfall
in den Voll-Modus sind dieselben wie beim Einschränken eines beliebigen Servers.
Volle Rechte behält das Konto nur mit `LCM_SELF_MANAGE_FULL=1` bei der
Installation.

**Bestehende Installationen bleiben, wie sie sind.** Ein Upgrade fasst ein
vorhandenes `lcm-svc` nicht mehr an - weder die sudoers-Regel noch die
`authorized_keys`. Einzige Ausnahme: Ist der Host bereits eingeschränkt, erneuert
`postinstall.sh` Helper, Whitelist und Shims über `lcm restricted-provision` -
die Whitelist wird dabei nie durch `NOPASSWD:ALL` ersetzt. Das ist Absicht: Früher schrieb jedes Paket-Update die
Zeile `NOPASSWD:ALL` neu und hätte damit eine eingeschränkte Whitelist still
wieder aufgehoben. Wer den eigenen Host umstellen will, nutzt die
Server-Aktion **Rechte einschränken**; beim Start sagt LCM im Protokoll an,
woran man ist (`security event=selfhost.full-sudo` bzw. `selfhost.restricted`). Was der eingeschränkte Modus leistet und was nicht, steht oben:
apt und Docker führen konstruktionsbedingt Code als root aus - wer den
Dienst übernimmt, erreicht darüber weiterhin Root auf dem Host, nur nicht mehr
mit einem Befehl.

Das ist eine bewusste Abwägung: Ein Werkzeug, das den eigenen Host verwaltet,
braucht dort dieselben Rechte wie auf jedem anderen verwalteten Server. Die
Installationsausgabe benennt den Vorgang bei **jeder** Installation.
:::

### Übergabe des Schlüssels

Der private Schlüssel wird **nicht dauerhaft im Dateisystem abgelegt**:

1. `postinstall.sh` erzeugt das Schlüsselpaar lokal, trägt den Public Key in
   die `authorized_keys` von `lcm-svc` ein und schreibt den Private Key nach
   `/var/lib/lcm/self-onboard.json` (Rechte 0600, Eigentümer `lcm`).
2. Beim nächsten Start liest LCM die Datei, verschlüsselt den Schlüssel mit dem
   Master-Key in die Datenbank und **löscht die Datei** - auch dann, wenn die
   Aufnahme scheitert oder bewusst unterbleibt. Ein Klartext-Schlüssel darf
   nicht liegen bleiben.

Der Host-Key von `127.0.0.1` wird dabei wie bei jedem anderen Server geprobt
und als Vertrauensanker gespeichert: Selbstverwaltung hebt das strikte
Host-Key-Checking nicht auf.

### Wann LCM sich NICHT selbst aufnimmt

| Fall | Verhalten |
|---|---|
| `LCM_NO_SELF_MANAGE=1` bei der Installation | Konto, sudoers-Regel und Übergabedatei entstehen gar nicht erst |
| Update einer bestehenden Installation | Es wird nichts neu eingerichtet - nur die erste Installation tut das |
| Container (Docker/Podman/LXC) | Kein Eintrag - dort ist „localhost" der Container, nicht der Host |
| Kein SSH-Dienst erreichbar | Kein Eintrag |
| localhost bereits aufgenommen | Kein Zweiteintrag (erkannt über Loopback + Port 22, nicht über den Namen) |
| Eintrag wurde gelöscht | Kommt nicht zurück - das Löschen setzt `self_server_disabled` |

Der letzte Fall ist der wichtigste Ausweg: Wer die Selbstverwaltung nicht will,
löscht den Server in der Weboberfläche. Das entfernt den Eintrag **und** hält
fest, dass er nicht erneut angelegt werden soll.

Updates legen weder Konto noch sudoers-Regel an. Eine Abwahl mit
`LCM_NO_SELF_MANAGE=1` oder ein späteres Entfernen von Hand bleibt also
bestehen. Wer den eigenen Rechner später doch verwalten will, nimmt ihn in der
Weboberfläche wie jeden anderen Server auf. Das gilt auch, wenn bei der ersten
Installation noch kein SSH-Dienst da war.

:::note[Rückbau von Hand]
Das Löschen des Servers entfernt den LCM-seitigen Zugang. Konto und sudoers-Regel
auf dem Host bleiben bestehen; wer auch die entfernen will:

```bash
sudo rm -f /etc/sudoers.d/lcm-svc
sudo userdel -r lcm-svc
```
:::

## Dateirechte: geprüft, nicht vorausgesetzt

Das Datenverzeichnis (`/var/lib/lcm`, Datenbank, Master-Key, TLS-Schlüssel
auch hochgeladener und bezogener Zertifikate, Backups) gehört dem
Dienstbenutzer allein: `0700`, Geheimnisse `0600`. Dazu zählt die Steuerbuchse
`control.sock` (`0600`): Nur der Dienstbenutzer und root dürfen die Befehle
`lcm tls` und `lcm network` an den laufenden Dienst schicken. Jeder Aufruf
trägt das Token aus `control.token` (`0600`, bei jedem Start neu): Ein
eingesperrter Scanner läuft als derselbe Benutzer, kann die Datei aber nicht
lesen. Die
Konfiguration (`/etc/lcm`) gehört root, Gruppe `lcm` darf lesen und schreiben
(Restore), sonst niemand. Das Paketskript setzt das - und LCM **prüft es beim
Start und alle 15 Minuten selbst** (`internal/perms`): Dateien, die dem Dienst
gehören, zieht es zurück fest; was es nicht richten kann (fremder Eigentümer,
root-eigene Konfiguration mit Welt-Rechten), meldet es als
`security event=permissions.insecure`. Ein `chmod 777`, ein Restore mit
falschem umask oder eine untergeschobene Datei bleiben so nicht unbemerkt.

## Eingaben: Grenzen an der Tür

Jeder Pfadparameter, der eine UUID sein muss (Jobs, SSH-Sitzungen,
Deep-Scan-Berichte), wird als UUID geparst, bevor eine Abfrage läuft. Namen
sind einzeilig und höchstens 64 Zeichen, Beschreibungen 1000, Skripte und
Custom-Aktionen 32 KiB; Steuerzeichen sind nirgends erlaubt. Hosts bestehen
nur aus den Zeichen eines Hostnamens oder einer IP-Adresse, Ports liegen in
1-65535, E-Mail-Adressen sind genau eine Adresse. Die Prüfung sitzt in den
Controllern (`validate.go`) und antwortet 422 mit dem Feldnamen - die
fachliche Prüfung im Service (Namen frei, Rollen bekannt, Cron gültig) bleibt
davon unberührt.

## At-Rest-Verschlüsselung & Master-Key-Rotation

Alle Geheimnisse in der Datenbank werden feldweise mit **AES-256-GCM** verschlüsselt. Der **Master-Key** liegt getrennt von der DB: beim ersten Start als `lcm.key` (Dateirechte 0600) im Datenverzeichnis, nach der Umstellung als systemd-Credential (siehe unten) nur noch verschlüsselt im Credential-Speicher (`internal/infrastructure/crypto`). Ohne ihn sind die verschlüsselten Felder unlesbar - deshalb gehört er in jedes [Backup](/guides/backups/); das Archiv trägt ihn auch dann, wenn keine Datei mehr existiert.

### Master-Key als systemd-Credential

`lcm credentials init` (als root) überführt den Schlüssel von der Datei in
ein systemd-Credential:

```bash
sudo lcm credentials init            # Bindung: TPM2 + Host-Schlüssel, wenn ein TPM da ist, sonst Host-Schlüssel
sudo lcm credentials init --with-key=tpm2
sudo systemctl restart lcm
```

Das Kommando verschlüsselt den Schlüssel mit `systemd-creds` nach
`/etc/credstore.encrypted/lcm.key`, prüft per Gegenprobe, dass genau der
aktuelle Schlüssel zurückkommt, schreibt die Unit-Ergänzung
`LoadCredentialEncrypted=lcm.key:…` und vernichtet erst dann `lcm.key`. Beim
Start entschlüsselt systemd das Credential in ein Verzeichnis im
Arbeitsspeicher, das nur der Dienst sieht (`$CREDENTIALS_DIRECTORY`); das
Journal meldet `master key source=credential`.

Was das bringt: Im Datenverzeichnis liegt kein Klartext-Schlüssel mehr. Eine
Kopie des Verzeichnisses, ein Archiv ohne Passphrase, ein verirrtes `rsync` -
alles ohne Wert. Mit TPM-Bindung gilt das auch für ein Abbild der ganzen
Maschine; mit reiner Host-Bindung (Container ohne TPM) enthält ein
Container-Backup den Host-Schlüssel von systemd mit - dort schließt erst
eine verschlüsselte Container-Sicherung die Lücke. Was es nicht bringt: Wer
root auf der laufenden Maschine hat, kommt weiterhin an den Schlüssel; das
ist der Preis des unbeaufsichtigten Neustarts.

Passt der gefundene Schlüssel nicht zur Datenbank, bricht LCM den Start ab,
bevor es etwas schreibt, siehe
[Wenn der Schlüssel nicht zur Datenbank passt](/guides/backups/#wenn-der-schlüssel-nicht-zur-datenbank-passt).

Reihenfolge beim Start: `LCM_ENCRYPTION_KEY` (ausdrückliche Vorgabe), dann
`lcm.key`, dann das Credential. Die Datei gewinnt bewusst gegen das
Credential: Nach einem Restore oder `rotate-db-key` liegt sie wieder da und
gehört zur Datenbank. LCM meldet den Zustand dann als
`security event=masterkey.file-overrides-credential`; `lcm credentials init`
erneut ausführen bringt den neuen Schlüssel ins Credential und entfernt die
Datei wieder.

Dasselbe Verfahren trägt zwei weitere Geheimnisse, jeweils als
`SetCredentialEncrypted=` in der Unit-Ergänzung: `trivy_token` (statt
`config.json`/Umgebung) und `backup_passphrase` (statt
`LCM_BACKUP_PASSPHRASE`). Ein Credential hat Vorrang vor Datei und Umgebung.

Für die Sicherungen selbst geht es noch einen Schritt weiter: Mit
**Empfänger-Schlüsseln** ([age](https://age-encryption.org), X25519) werden
die Archive an öffentliche Schlüssel verschlüsselt - auf dem Server liegt
dann für das geplante Backup **kein Geheimnis mehr**, der private Schlüssel
bleibt offline beim Betreiber. Wer den Host übernimmt, hat die Archive, aber
nicht den Schlüssel dazu. Einrichtung in der [Backup-Anleitung](/guides/backups/).

Verschlüsselt gespeichert werden u.&nbsp;a. (vollständige Liste in `internal/storage/rotate.go`):

- **SSH-Zugänge:** Server-Private-Key (`servers.private_key_enc`), das Default-SSH-Passwort und der Onboarding-SSH-Key in den Einstellungen;
- **RouterOS-Login-Passwort** (`servers.login_password_enc`) für Geräte mit Passwort-Authentifizierung;
- **2FA-Secrets** der Benutzer (`users.totp_secret_enc`) und Linux-User-Passwörter;
- **System-Mailer**-SMTP-Passwort und **Benachrichtigungskanal-Secrets** (SMTP-Passwort bzw. Webhook-URL);
- **CrowdSec-Zugänge** auf dem LCM-Host: LAPI-Maschinen-Passwörter (`crowdsec_lapis.password_enc`) und Console-Key (`crowd_sec_console_key_enc`);
- die **Zugangsdaten des DNS-Anbieters** für Let's Encrypt mit DNS-01 (`global_settings.acme_dns_config_enc`). Die Schlüssel hochgeladener und bezogener Zertifikate liegen als Dateien mit `0600` im Datenverzeichnis und gehören zum System-Backup.

Großvolumige Konsolen-Ausgaben (Job-/SSH-Output) sowie der Server-Host/-Name laufen über einen GORM-Serializer (`aesgcm`); der Servername trägt zusätzlich einen aus dem Master-Key abgeleiteten **Blindindex** für die Suche, ohne den Klartext zu speichern.

Werte ab 512 Byte komprimiert der Serializer **vor** dem Verschlüsseln mit zstd - verschlüsselte Daten lassen sich hinterher nicht mehr komprimieren, und Konsolen-Ausgaben schrumpfen dabei auf etwa ein Sechstel. Der Preis: Die Länge eines Werts verrät etwas über seinen Inhalt. Ausnutzbar ist das nach dem Muster von CRIME/BREACH nur, wenn ein Angreifer eigenen Text neben ein Geheimnis in **dasselbe** Feld bringt und die Länge wiederholt beobachten kann. Konsolen-Ausgaben werden vor dem Speichern redigiert und liegen at rest; ein solcher Beobachtungskanal besteht nicht.

**Klartext-Reste:** Installationen aus der Zeit vor der Feldverschlüsselung können in freien Seiten der Datenbankdatei noch alte Ausgaben im Klartext haben. Die nächtliche Log-Bereinigung verdichtet die Datenbank deshalb einmal je Installation (`VACUUM`) und kürzt dabei das Write-Ahead-Log. Reicht der freie Plattenplatz nicht (etwa das Doppelte der Datenbank), steht eine Warnung im Protokoll, und LCM versucht es beim nächsten Lauf erneut.

**Rotation:** Das Unterkommando `lcm rotate-db-key` erzeugt einen neuen Master-Key und verschlüsselt alle registrierten Felder in **einer** Transaktion neu - die DB bleibt nie in einem gemischten Zustand. Der Blindindex des Servernamens wird dabei mit dem neuen Schlüssel neu berechnet. Neu eingeführte verschlüsselte Spalten müssen in `encryptedColumns` (bzw. `serializerColumns`) registriert werden, damit die Rotation sie erfasst.

Vor dem Umschreiben legt das Kommando den neuen Schlüssel als `lcm.key.new` in das Datenverzeichnis (0600, Eigentümer wie `lcm.key`) und benennt ihn danach in `lcm.key` um. Bricht es dazwischen ab, liegt der Schlüssel zur Datenbank immer auf der Platte: Passt `lcm.key` nicht mehr, nennt die Meldung beim Start die `lcm.key.new` und ob sie passt - dann benennst du sie in `lcm.key` um.

Das Kommando läuft nur, wenn kein Dienst auf dem Datenverzeichnis läuft (Sperre auf dem Verzeichnis, `flock`): Ein laufender Dienst schriebe sonst mit dem alten Schlüssel weiter. Während der Rotation startet der Dienst nicht. Kommt der Schlüssel aus `LCM_ENCRYPTION_KEY`, bricht das Kommando ab, ohne etwas zu ändern - die Variable hätte Vorrang vor dem neuen Schlüssel in `lcm.key`.

## LCM Remote (Agent-Listener)

Server hinter NAT verbinden sich **ausgehend** per `lcm-agent` (MQTT-über-WebSocket) auf einem **eigenen, dedizierten Port** (Default `9320`, `internal/remote`) - getrennt von UI/REST. Der Enrollment-Token wird nur bei der Erstanzeige im Klartext gezeigt; at rest liegt ausschließlich sein Hash. Der Agent-Listener liefert das Zertifikat nach dem angefragten Namen aus (eigenes Zertifikat, sonst das der LCM-eigenen CA). Der Agent **pinnt** beim Enrollment den Fingerprint des Zertifikats, das LCM für seine Adresse ausliefert, dazu die ausstellende Zertifizierungsstelle, soweit sie eine eigene ist (MitM-Schutz). Eine private Zertifizierungsstelle gilt nur zusammen mit der **Namensprüfung** gegen die Adresse des Agents. Kommandos über den Agent-Transport unterliegen derselben Stille-Frist wie der Job-Watchdog: Sie werden abgebrochen, wenn über die erlaubte Zeit hinaus keine Ausgabe mehr entsteht. Details: [LCM Remote](/guides/remote/).

## MCP-Schnittstelle (KI-Agenten)

Der optionale MCP-Listener (`internal/mcp`, Default aus, Port `9330`, Bind-Adresse wie die Weboberfläche) gibt KI-Agenten **ausschließlich read-only** Server-Eigenschaften heraus. Sicherheitsrelevant:

- **Eigener Scope:** Zugriff nur mit einem API-Key vom Scope `mcp` (Bearer-Token); solche Keys funktionieren nirgends sonst.
- **Rechte des Besitzers:** Jede Anfrage braucht beim Besitzer des Keys `servers:read` und keine offene Pflicht (Passwortwechsel, 2FA-Einrichtung), sonst **403**. Sichtbar sind nur die Server in seinem Sichtbereich.
- **Whitelist-DTO:** Serialisiert wird ausschließlich das kuratierte `ServerView`-Struct - **niemals** das `domain.Server`. Es trägt per Konstruktion keine Passwörter, Login-Benutzer, privaten/öffentlichen Schlüssel, Host-Key-Fingerprints oder Agent-Token.
- **Keine Schreib-Tools:** Es gibt nur `list_servers`, `get_server` und `fleet_summary` - keine konfigurierenden Aktionen.
- **Immer verschlüsselt:** Der Endpunkt spricht ausschließlich HTTPS (Zertifikatspool von LCM), auch auf bestehenden Installationen. Ein Client mit `http://` kommt nicht durch.
- **Zur Laufzeit schaltbar:** mit einem Schalter unter *Einstellungen → Allgemein* und *Einstellungen → MCP*. Details: [MCP-Schnittstelle](/guides/mcp/).

## Weitere Maßnahmen

- **Fehler-Handling:** Interne Fehler erreichen den Client nur als generisches „interner Serverfehler" - keine Stacktraces oder SQL-Details.
- **Security-Header:** `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy` (siehe `middlewares/security.go`).
- **XSS:** Die Oberfläche rendert ausschließlich über Lit-Templates (automatisches Escaping), dazu kommen die strenge CSP und Trusted Types.
- **Eingabeprüfung:** Das Backend prüft jede Eingabe selbst und verlässt sich nicht allein auf gebundene Parameter. Eine Suchmetrik weist SQL in Strings ab, Zahlen haben feste Grenzen, IP-Adressen, Netze und IPv6 werden streng geprüft (`internal/inputcheck`, `middlewares.InputGuard`).
- **Build-Gates:** `make build` bricht bei `npm audit`- oder `govulncheck`-Funden ab.
- **Default-Bind:** `127.0.0.1` - wer nach außen exponiert, setzt bewusst `"host": "0.0.0.0"` und sollte TLS mit einem echten Zertifikat ausliefern, entweder über ein eigenes Zertifikat oder Let's Encrypt in LCM selbst ([Zertifikate](/guides/zertifikate/)) oder über einen Reverse-Proxy (Caddy, nginx).
- **Netzbereiche je Dienst:** Für Weboberfläche, Agent und MCP gibt es je eine Liste erlaubter Netze (Einstellung in der Oberfläche, die nur ein Admin ändert; die config.json spiegelt sie als `allowed_ips`, `agent_allowed_ips`, `mcp_allowed_ips`). Leer heißt alle Netze, der Standard. Nicht passende Clients erhalten früh **403** (Middleware `IPAllowlist`, vor Auth/Logging). Die Listen sind zur Laufzeit austauschbar. Die config.json sperrt die Oberfläche nicht, nur eine Umgebungsvariable sperrt ein Feld (und die gilt für Ports, nicht für Netzlisten). Eine Aussperrung behebst du über die Konsole: Setze die Liste in der config.json auf `[]` und starte LCM neu, oder rufe `lcm network reset` auf, das die Einstellung und die Datei zurücksetzt. Wie Datei und Oberfläche zusammenspielen, steht unter [Konfigurationsdatei config.json](/guides/config-json/#datei-oberfläche-und-umgebung). LCM lehnt eine Liste der Weboberfläche ab, die den eigenen Admin ausschlösse, und trennt Agenten außerhalb einer engeren Agent-Liste erst nach Bestätigung. Gefiltert wird die Adresse des Clients: die der direkten TCP-Verbindung, hinter einem Reverse-Proxy mit `trust_proxy_header: true` **plus** `trusted_proxies` die aus `X-Forwarded-For` (nur von diesen Peers). Ausgenommen sind der öffentliche Agent-Download und die Prüfung von Let's Encrypt auf Port 80. Der Matcher liegt im Paket `internal/netfilter`. Siehe [Erlaubte Netzbereiche](/guides/netzbereiche/) und [Reverse-Proxy](/guides/reverse-proxy/).
- **Zertifikate prüfen vor dem Laden:** Jedes Zertifikat (Datei, Upload, ACME) durchläuft PEM-Prüfung, Schlüsselabgleich, Gültigkeit und `serverAuth`, bevor es ausgeliefert wird. Besteht es nicht, bleibt der bisherige Stand aktiv. Geändert, hochgeladen oder per Let's Encrypt bezogen wird es nur mit dem Recht `system:endpoints`, jede Änderung steht im Audit-Log. Die Programmdatei für den DNS-Anbieter `exec` legt allein die config.json fest (`acme_dns_exec`), kein Konto in LCM.
- **Rumpf-Budget:** 1 MiB je Anfrage, geprüft an der Kopfzeile, bevor der Rumpf gelesen wird (`middlewares.BodyBudget`, Request-Streaming). Das große Limit von 64 MiB gilt allein dem Backup-Upload. Rümpfe ohne Längenangabe (chunked) werden außerhalb des Uploads abgewiesen.
- **E-Mail-Adresse nur mit Passwort:** Die eigene Adresse empfängt den Passwort-Reset. Sie zu ändern verlangt das aktuelle Passwort - eine erbeutete Sitzung allein kann das Konto nicht auf eine fremde Adresse umbiegen.
- **Konsolen-Fahrkarte im Sichtbereich:** Die Fahrkarte für die Web-Konsole gibt es nur für Server, die der Benutzer sehen darf - das Konsolen-Recht allein reicht nicht.
- **Konsole nur, solange die Anmeldung gilt:** Die Fahrkarte ist an Benutzer und Anmeldung (Browser-Sitzung oder API-Schlüssel) gebunden. Beim Einlösen und während die Konsole offen ist, prüft LCM Anmeldung, aktives Konto, `servers:console`, Sichtbarkeit des Servers und ob die Konsole noch erlaubt ist - nach jeder ändernden Anfrage sofort, sonst alle 10 Sekunden. Scheitert die Prüfung selbst (Datenbank nicht erreichbar), endet die Konsole nach einer Minute.
- **Sicherheitsprotokoll:** Anmeldungen (`login.ok`, `login.failed`, `login.locked`, `login.2fa.*`), Passwort- und E-Mail-Änderungen, Zweitfaktor, API-Schlüssel und Konsolen-Fahrkarten landen als **eine Journal-Zeile** mit dem festen Text `security` und der Client-Adresse (`middlewares.SecurityEvent`). Erfolge sind INFO, alles andere WARN: `journalctl -u lcm -p warning | grep security`. Anders als das Audit-Log in der Datenbank lässt sich das Journal weiterleiten und ist für fail2ban greifbar (`event=login.failed ip=<HOST>`).
