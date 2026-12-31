---
sidebar:
  order: 18
title: Alarme & Benachrichtigungen
description: Regelbasierte Alarme (Festplatte, CVEs, Heartbeat …) mit Schwere, Cooldown und Versand per E-Mail oder Webhook (z.B. Microsoft Teams).
---

LCM wertet periodisch Monitoring-Kriterien aus und benachrichtigt bei
Überschreitung über konfigurierbare Kanäle. Die Auswertung läuft als
system-globaler Zeitplan - **fest alle 30 Minuten**, das Intervall ist wie die
übrigen Kernfunktionen nicht einstellbar.

## Benachrichtigungskanäle

Unter *Einstellungen → Benachrichtigungen* legst du Kanäle an. Ein Kanal wird
von Alarm-Regeln referenziert und ist gegen Löschen geschützt, solange ihn
eine Regel nutzt.

- **E-Mail (SMTP)** - eigener Postausgang je Kanal (Host, Port,
  Verschlüsselung, Absender, Empfänger; Passwort verschlüsselt gespeichert).
  Die **Verschlüsselung** wählst du aus: *TLS* (verschlüsselt ab dem
  Verbindungsaufbau, üblich Port 465), *STARTTLS* (Pflicht, üblich Port 587;
  bietet der Server es nicht an, wird nichts gesendet) oder *Keine* (üblich
  Port 25; Passwort und Inhalt gehen im Klartext durchs Netz, nur in
  vertrauenswürdigen Netzen). Der **Absender** darf einen Anzeigenamen
  tragen, etwa `LCM <lcm@example.com>`. Dieselben Angaben gelten für den
  E-Mail-Versand unter *Einstellungen → Allgemein*.
- **Webhook** - HTTPS-POST an eine Ziel-URL, wahlweise als **generisches
  JSON** (für eigene Automationen) oder als **Microsoft-Teams-Format**
  (Adaptive Card). Für Teams legst du dort einen Workflow „Bei Empfang einer
  Webhookanforderung" an und trägst dessen URL in LCM ein. Die URL ist ein
  Geheimnis - sie wird verschlüsselt gespeichert und nie wieder angezeigt;
  HTTPS ist Pflicht (HTTP nur für localhost-Tests).
- **Standard-E-Mail (System)** - der verwaltete Kanal des
  [Standard-E-Mail-Versands](#standard-e-mail-versand-system-mailer):
  keine eigene Konfiguration, Empfänger sind die dort hinterlegten
  Admin-Adressen. Ein-/ausschalten unter *Einstellungen → Allgemein*.

Änderst du an einem Kanal den Typ, den SMTP-Server (Host, Port,
Verschlüsselung) oder den SMTP-Benutzer, gibst du Passwort bzw. URL neu ein. Das
gespeicherte Geheimnis geht so nie an ein anderes Ziel.

Dasselbe gilt für den Standard-E-Mail-Versand unter *Einstellungen → Allgemein*.

### Webhook-Ziel im eigenen Netz

Ein öffentlicher Dienst wie Teams bringt sein Zertifikat mit - bei einem
eigenen Empfänger im internen Netz muss man es selbst stellen. Zwei Punkte
sind dabei nicht verhandelbar:

- **HTTPS ist Pflicht.** `http://` wird nur für `localhost`, `127.0.0.1` und
  `::1` akzeptiert; ein Ziel im LAN muss also `https://` sein.
- **Das Zertifikat wird geprüft.** LCM schaltet die Prüfung nicht ab. Ein
  selbstsigniertes Zertifikat, dem der LCM-Host nicht vertraut, führt zum
  Fehlschlag - auch wenn der Empfänger erreichbar ist.

Für einen eigenen Empfänger heißt das: ein Zertifikat ausstellen, das **die
IP-Adresse (oder den Namen) als SAN führt**, und die ausstellende CA auf dem
**LCM-Host** hinterlegen - nicht auf dem Empfänger.

```bash
# Auf dem LCM-Host: eigene CA als vertrauenswürdig eintragen
sudo cp meine-ca.crt /usr/local/share/ca-certificates/
sudo update-ca-certificates
sudo systemctl restart lcm
```

Der Neustart ist nötig, weil der Dienst den Zertifikatsspeicher beim Start
liest. Gegenprobe vor dem Anlegen des Kanals - schlägt sie fehl, scheitert
auch der Webhook:

```bash
curl https://<empfänger>:<port>/   # ohne -k: muss ohne Zertifikatsfehler durchlaufen
```

:::tip[Erst „Testen" drücken, dann Regeln bauen]
Jeder Kanal hat eine Schaltfläche **Testen**, die eine Beispiel-Nachricht
verschickt. Sie meldet den Fehler des Zielsystems im Klartext - deutlich
schneller, als auf einen echten Alarm zu warten und zu rätseln, warum nichts
ankommt.
:::

## Standard-E-Mail-Versand (System-Mailer)

Unabhängig von den Alarm-Kanälen gibt es unter *Einstellungen → Allgemein*
den **Standard-E-Mail-Versand**: den System-Postausgang für transaktionale
Mails - **Passwort-Reset-Links**, **Einladungslinks** für neue Benutzer und
Hinweise an die Admin-Empfänger. Eine Checkbox bietet ihn zusätzlich als
Benachrichtigungskanal an (siehe oben); der „Testnachricht senden"-Button
prüft die gespeicherte Konfiguration.

Damit Benutzer den Self-Service-Reset („Passwort vergessen?" auf der
Login-Seite) nutzen können, brauchen sie eine **E-Mail-Adresse** am Konto.
Der Reset-Link ist 1 Stunde gültig und einmal verwendbar; ob eine Adresse
existiert, verrät der Endpunkt nicht (kein User-Enumeration), und er ist pro
Client-IP gedrosselt.

## Alarm-Regeln

Unter *Einstellungen → Alarme*. Jede Regel bindet ein Kriterium an einen Kanal
und optional an **Servergruppen** (ohne Auswahl gilt sie für alle Server) - so
lassen sich Schwellen je Infrastruktur unterschiedlich streng setzen. Es lassen
sich mehrere Gruppen zugleich wählen; ein Server in mehreren gewählten Gruppen
wird trotzdem nur einmal ausgewertet.

| Typ | Auslöser |
|---|---|
| **Speicherplatz knapp** | Belegung erreicht den prozentualen Schwellenwert |
| **Speicherplatz-Prognose** | die lineare Hochrechnung überschreitet das Limit innerhalb der Frist |
| **Sicherheitslücken (CVE)** | CVE-Funde ab der konfigurierten Mindest-Schwere |
| **Ausstehende Updates** | Zahl offener Paket-Updates übersteigt den Schwellenwert |
| **Kein Kontakt (Heartbeat)** | letzter Server-Kontakt liegt länger als *n* Stunden zurück |
| **Neustart erforderlich** | das System fordert nach einem Update selbst einen Neustart an (z.&nbsp;B. neuer Kernel) - reines Ja/Nein-Kriterium ohne Schwellenwert |
| **APT-Cache nicht erreichbar** | einer der [APT-Caches](/guides/apt-cache/) antwortet nicht; die Meldung nennt jeden betroffenen. Bleibt stumm, solange unter *Einstellungen → APT-Cache* kein Cache hinterlegt ist |
| **Tiefenprüfung mit Befunden** | der letzte [Deep Scan](/guides/deep-scan/) hat Warnungen oder kritische Befunde ergeben (Härtung/Fehlkonfiguration oder eine Kernel-Reboot-Lücke) - reines Ja/Nein-Kriterium ohne Schwellenwert |
| **CrowdSec-LAPI nicht erreichbar** | eine der zentralen CrowdSec-LAPIs antwortet nicht oder lehnt den hinterlegten Maschinen-Login ab; die Meldung nennt jede betroffene. Greift nur auf dem LCM-Host und bleibt stumm, solange unter *Einstellungen → CrowdSec* keine LAPI hinterlegt ist |
| **CVE-Datenbank veraltet** | die Schwachstellen-Datenbank des CVE-Scanners ist älter als 48&nbsp;Stunden oder wurde nie geladen. Wichtig, weil eine alte Datenbank keinen Fehler meldet, sondern veraltete Ergebnisse liefert - nach außen sieht das wie „keine Sicherheitslücken" aus. Greift nur auf dem LCM-Host |
| **System-Backup überfällig** | automatische Backups sind aktiviert, aber das jüngste Backup ist älter als das **Doppelte des Intervalls** - oder es existiert noch gar keines. Misst bewusst das Ergebnis statt einzelner Fehlversuche: egal, auf welchem Weg das Backup ausblieb, gemeldet wird der fehlende Stand. Greift nur auf dem LCM-Host |
| **Frühwarnung: neue Befunde** | offene Befunde der [Frühwarnung](/guides/security-cve/#frühwarnung-osv) ab der konfigurierten Mindest-Schwere. Schadpakete lösen immer aus; Befunde, die unter *Sicherheit* zur Kenntnis genommen wurden, lösen nicht mehr aus, bis sie nach der Behebung erneut auftreten, höher eingestuft oder als ausgenutzt bekannt werden |
| **Zertifikat-Erneuerung fehlgeschlagen** | der letzte Lauf, der ein [Zertifikat bei Let's Encrypt](/guides/zertifikate/#lets-encrypt-acme) ausstellt oder erneuert, ist gescheitert. Die Meldung nennt den Grund, der Alarm bleibt, bis ein Lauf gelingt, und LCM versucht es stündlich wieder. Reines Ja/Nein-Kriterium ohne Schwellenwert. Greift nur auf dem LCM-Host |
| **Aktion fehlgeschlagen** | LCM kann auf einem Server nicht mehr handeln: Updates scheitern, die Verbindung ist weg, Regeln oder der CVE-Scan schlagen fehl, oder die Paketläufe sind stillschweigend ausgeblieben (Stillstand). Löst **sofort** aus, wenn eine Kategorie der Betriebsfähigkeit ausfällt, meldet die Rückkehr als **Entwarnung** (Schwere *info*) und erinnert nach Ablauf des Cooldowns, solange der Fehler besteht. Jede Kategorie wird für sich entprellt. Eine belegte dpkg-Sperre zählt erst ab dem zweiten Fehlschlag in Folge. Der Stillstand meldet erst auf der roten Stufe (Einstellungen → Allgemein); die gelbe bleibt ein Hinweis in der Ampel. Die Meldung nennt Kategorie, Fehlerklasse und Hinweis, **nie die Rohausgabe** des Servers |

## Beispiele je Alarmtyp

Alle Beispiele werden unter *Einstellungen → Alarme* als Regel angelegt. Wo
kein Schwellenwert angegeben ist, greift der eingebaute Standard.

- **Speicherplatz knapp** - „Root-Partition wird eng": Schwellenwert
  **85&nbsp;%**, Gruppe *Datenbanken*, Schwere *warning*. Ohne Schwellenwert
  gilt der Default **90&nbsp;%**.
- **Speicherplatz-Prognose** - „Volläuft in Kürze": Frist **7 Tage**, alle Server,
  Schwere *warning*. Die lineare Hochrechnung aus dem
  [Speicher-Verlauf](/guides/monitoring/) meldet, bevor die Platte tatsächlich
  voll ist (Default-Frist: 10 Tage).
- **Sicherheitslücken (CVE)** - „Kritische Lücken sofort": Mindest-Schwere **critical**,
  alle Server, Schwere *critical*. Eine zweite, lockerere Regel mit
  Mindest-Schwere **high** nur für die Gruppe *Produktion* (Default: `high`).
- **Ausstehende Updates** - „Patch-Rückstand": erlaubte Zahl offener Updates
  **0** (jedes ausstehende Update meldet), Gruppe *Produktion*. Für Staging
  großzügiger, z.&nbsp;B. **20**.
- **Kein Kontakt (Heartbeat)** - „Server meldet sich nicht": Timeout **6 Stunden**, alle
  Server, Schwere *critical* (Default: 24 Stunden).
- **Neustart erforderlich** - „Kernel wartet auf Reboot": kein Schwellenwert,
  Gruppe *Produktion*, Schwere *warning*. Löst aus, sobald der Server nach
  einem Update selbst einen Neustart anfordert.
- **APT-Cache nicht erreichbar** - kein Schwellenwert; nur sinnvoll, wenn
  unter *Einstellungen → APT-Cache* mindestens ein Cache hinterlegt ist.
- **Tiefenprüfung mit Befunden** - „Härtungsbefunde melden": kein Schwellenwert, Schwere
  *warning*. Löst aus, sobald ein Deep Scan Warnungen oder kritische Befunde
  liefert.
- **Aktion fehlgeschlagen** - „Server nicht mehr pflegbar": kein Schwellenwert,
  alle Server, Schwere *critical*. Der Cooldown ist die Erinnerungsfrist (z.&nbsp;B.
  1440 Minuten für eine tägliche Erinnerung).

## Schwere & Cooldown

Jede Regel hat eine **Schwere** (in der Oberfläche *Dringlichkeit*) und einen
**Cooldown** (*Sperrfrist*, in Minuten): Der jüngste Alarm je (Regel, Server)
entprellt weitere Benachrichtigungen, damit kein Alarm-Spam entsteht. **`0`
bedeutet „keine Sperre"**: Jede Auswertung (alle 30&nbsp;Minuten) meldet
erneut. Neue Regeln starten mit **360&nbsp;Minuten (6&nbsp;h)** als sichtbarem
Vorgabewert. Ausgelöste Alarme landen in der **Alarm-Historie**
(inkl. Versand-Status); sie wird nach der Log-Aufbewahrungsfrist bereinigt.

Scheitert der Versand, versucht es LCM mit demselben Alarm höchstens dreimal
erneut: bei der nächsten Auswertung, dann frühestens eine und vier Stunden nach
dem Alarm, immer nur, solange der Zustand besteht und die Sperrfrist läuft.
Ein Versand, den ein Neustart von LCM abbricht, zählt als gescheitert und wird
ebenso nachgeholt. Schadpakete der Frühwarnung haben je Server eine eigene
Sperrfrist.

## Zusammenspiel

Die Alarm-Auswertung nutzt dieselben Daten wie das Monitoring - u.&nbsp;a. die
CVE-Funde aus dem [CVE-Scan](/guides/security-cve/) und den
[Speicher-Verlauf](/guides/monitoring/). Es ist also keine doppelte Erfassung
nötig; Alarme sind die Benachrichtigungsschicht über dem vorhandenen Bestand.
