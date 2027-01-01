---
sidebar:
  order: 21
title: LCM Remote (lcm-agent)
description: Server hinter NAT per ausgehendem Agent verwalten - auf einem eigenen, dedizierten Port.
---

Neben dem klassischen SSH-Onboarding kann ein Server auch per **lcm-agent**
verwaltet werden (**LCM Remote**). Der Agent läuft als Dienst auf dem Zielserver
und verbindet sich **ausgehend** per MQTT-über-WebSocket mit LCM - ideal für
Server hinter NAT, ohne feste IP oder unterwegs. Kommandos laufen dann über den
Agent statt per SSH, transparent für alle Funktionen (Scans, Updates, Docker,
Firewall …).

## Agent oder SSH?

Beide Transporte sind gleichwertig - dieselben Scans, Regeln und Jobs laufen
darüber. Die Wahl hängt an der Netz-Topologie:

| Situation | Empfehlung |
| --- | --- |
| Server hinter NAT / ohne eingehende Erreichbarkeit | **Agent** (verbindet ausgehend) |
| Wechselnde/dynamische IP, Roaming (Notebook) | **Agent** |
| Du willst keinen eingehenden SSH-Port öffnen | **Agent** |
| Klassischer Server mit erreichbarem SSH | **SSH** |
| Key-Rotation, Reconnect nötig | **SSH** (diese Aktionen sind agentseitig ausgeblendet) |

Wie die SSH-Anbindung abläuft, steht unter [SSH-Anbindung](/guides/ssh/).

Ein Server ist entweder das eine **oder** das andere - der Transport steht beim
Anlegen fest.

## Dedizierter Agent-Port

Die Agent-Kommunikation läuft auf einem **eigenen, dedizierten Port** - getrennt
von der Weboberfläche und der REST-API:

- Auf dem **Agent-Port** liegt **ausschließlich** der Agent-Endpunkt
  (`GET /mqtt`). Keine UI, keine REST-API, keine statischen Dateien; alles andere
  auf diesem Port antwortet mit 404.
- Auf dem **UI/REST-Port** gibt es **keine** Agent-Schnittstelle.

| Einstellung | Bedeutung | Default |
| --- | --- | --- |
| `agent_port` | Port des Agent-Listeners; ein altes `0` liest LCM als „Agent aus“ (`agent_enabled: false`) | `9320` |
| `agent_host` | Bind-Adresse des Agent-Listeners | `0.0.0.0` |

Beides steht in der `config.json` und lässt sich per Umgebungsvariable
übersteuern (`LCM_AGENT_PORT`, `LCM_AGENT_HOST`) - `LCM_AGENT_PORT=0` deaktiviert
den Agent-Listener ganz. Der Agent-Port bindet standardmäßig an **alle
Interfaces** (`0.0.0.0`), weil sich die Agents von außen verbinden; die UI bleibt
auf ihrer eigenen Bind-Adresse (Default `127.0.0.1`, üblicherweise hinter einem
Reverse-Proxy).

**Agent an und aus.** Unter *Einstellungen → Allgemein* hat der Agent einen
Schalter, in der Karte *Onboarding* und unter seiner Adresse im Block *Öffentliche
Adressen* (ab Werk an). Ist er aus, nimmt der Agent-Port keine Verbindung an,
verbundene Agenten trennen sich, und der Assistent *Server hinzufügen* erzeugt
keinen Enroll-Befehl. Vor dem Ausschalten nennt die Seite, wie viele Server den
Agenten nutzen ([Öffentliche Adressen & Adressmodus](/guides/adressen/#agent-und-mcp-an--und-ausschalten)).

`config.json` (Ausschnitt):

```json
{
  "host": "127.0.0.1",
  "port": 9310,
  "agent_host": "0.0.0.0",
  "agent_port": 9320
}
```

Der Agent-Port **darf nicht** mit dem UI/REST-Port übereinstimmen - LCM lehnt
eine solche Config beim Start ab (jeder Listener braucht einen eigenen Port).

:::note[TLS & Firewall]
Der Agent-Listener liefert das Zertifikat nach dem Namen aus, unter dem der
Agent ihn aufruft: ein eigenes Zertifikat, das diesen Namen nennt, sonst das
LCM-Zertifikat (siehe
[Zertifikate, Let's Encrypt & Port 443](/guides/zertifikate/)). Beim Enrollment
wird der **SHA-256-Fingerprint** des Zertifikats, das LCM für den Namen der
Agent-Adresse ausliefert, ins Token eingebettet; der Agent pinnt ihn beim
Erstkontakt (MitM-Schutz, analog zur SSH-Fingerprint-Bestätigung). Öffne den
Agent-Port (Default **9320**) in der Firewall, damit die Agents ihn erreichen.
Im `--dev`-Modus läuft der Listener ohne TLS (HTTP) und ohne Pin - nur für
lokale Tests.
:::

### Token und Verschlüsselung bei der Anmeldung

`lcm-agent enroll <agent-url> -` fragt das Token ab, die Eingabe bleibt
unsichtbar; für Skripte gibt es `--token-file <datei>` (nur für root lesbar
anlegen). Das Token selbst als Argument geht weiter, steht dann aber in der
Prozessliste, im sudo-Protokoll und im Verlauf der Shell. Agenten bis 2.5.2
kennen nur diese Form.

Eine Adresse mit `http://` nimmt `enroll` nur für den eigenen Rechner an, denn
ohne TLS sind Token und die Befehle, die als root laufen, unterwegs lesbar. Wer
das trotzdem will, ergänzt `--allow-http`. Schon eingerichtete Agenten laufen
weiter und warnen beim Start im Journal.

## Ohne Reverse-Proxy: Agent über Port 443

Der Agent braucht keinen Proxy davor. Im Adressmodus C (oder mit
`shared_tls_listen: ":443"` in der `config.json`) nimmt LCM Weboberfläche, Agent
und MCP auf einem Port an und unterscheidet sie am Namen
([Öffentliche Adressen & Adressmodus](/guides/adressen/)). Trägst du unter
*Einstellungen → Allgemein* als Namen für Agenten `agent.example.com` ein,
richtest du den Agent so ein:

```sh
sudo lcm-agent enroll https://agent.example.com -
```

Wem der Agent dabei vertraut:

- **Zertifikat einer öffentlichen Zertifizierungsstelle (Let's Encrypt):** Der
  Agent prüft es mit den Zertifikaten seines Systems und dem Namen seiner
  Adresse. Das geht mit jedem Agent.
- **Zertifikat einer eigenen (privaten) Zertifizierungsstelle:** Das Token trägt
  die Stelle mit. Ein Agent, den du mit einem solchen Token einrichtest, pinnt
  sie und vertraut jedem Zertifikat von ihr, das den Namen seiner Adresse trägt,
  auch nach einer Erneuerung. Ältere Agenten folgen nur dem Fingerprint des
  Zertifikats, ihrem gemerkten Schlüssel oder dem LCM-Zertifikat.
- **Aufruf per IP oder unter einem unbekannten Namen:** LCM liefert das
  LCM-Zertifikat aus, dem Agenten ab 2.1 über die gemerkte LCM-Zertifizierungsstelle
  vertrauen. Ein Wechsel auf ein eigenes Zertifikat und zurück trennt keinen
  Agenten.

Alles Weitere steht unter [Zertifikate, Let's Encrypt & Port 443](/guides/zertifikate/#agenten-und-zertifikate).
Wer einschränken will, woher sich Agenten verbinden dürfen, setzt
[Erlaubte Netzbereiche](/guides/netzbereiche/) für den Agent.

## Hinter einem Reverse-Proxy

Der Agent-Port lässt sich hinter nginx, Apache, Traefik oder Caddy legen. Er
verlangt dabei mehr als ein gewöhnlicher HTTP-Dienst, und zwar aus drei
Gründen:

1. **Es ist eine WebSocket-Verbindung.** Der Agent spricht MQTT über
   WebSocket (`GET /mqtt`, Subprotokoll `mqtt`, binäre Frames). Ohne
   Upgrade-Weiterleitung kommt gar keine Verbindung zustande.
2. **Sie bleibt offen.** Der Agent hält sie dauerhaft und schickt alle
   **30 Sekunden** ein Keepalive. Ein Proxy mit dem üblichen Lesetimeout von
   60 Sekunden kappt sie trotzdem regelmäßig - der Agent verbindet sich zwar
   neu, aber der Server wirkt dabei ständig kurz offline.
3. **Das Zertifikat entscheidet.** Im Enrollment-Token steckt der Fingerprint
   des Zertifikats, das LCM selbst ausliefert. Terminiert der Proxy TLS mit
   einem eigenen Zertifikat, passt der Pin nicht mehr - siehe unten.

### Zertifikat: was beim Proxy passiert

Der Agent prüft in dieser Reihenfolge:

1. Stimmt der **gepinnte Fingerprint** aus dem Token? Dann ist alles gut.
2. Sonst: Lässt sich die **Zertifikatskette regulär prüfen**, samt Hostname?
   Dann ebenfalls.

Daraus folgt der Regelfall hinter einem Proxy: Terminiert er TLS mit einem
öffentlich vertrauenswürdigen Zertifikat (Let's Encrypt), **greift Weg 2** -
der Pin passt nicht, die Kette schon. Wichtig ist nur, dass beim `enroll` die
**öffentliche Adresse** angegeben wird, auf die das Zertifikat lautet:

```sh
sudo lcm-agent enroll https://lcm.example.com:9320 -
```

Ein selbstsigniertes Zertifikat auf dem Proxy scheitert an beiden Wegen. Dann
gibt es zwei saubere Möglichkeiten: den Agent-Port **am Proxy vorbei**
durchreichen (TCP-Passthrough, Weg 1 bleibt intakt) - oder ein Zertifikat
verwenden, dem die Agents ohnehin vertrauen.

:::caution[TLS am Proxy beenden heißt: der Proxy sieht alles]
Der Agent-Kanal trägt Verwaltungs-Kommandos, die auf dem Zielsystem als root
laufen. Wer den Proxy kontrolliert, kontrolliert damit die Agents. Auf einem
fremdverwalteten Proxy gehört der Agent-Port deshalb im TCP-Passthrough
durchgereicht, nicht terminiert.
:::

### nginx

Eigener `server`-Block für den Agent-Port - er trägt nur `/mqtt`:

```nginx
server {
    listen 9320 ssl;
    http2 on;
    server_name lcm.example.com;

    ssl_certificate     /etc/letsencrypt/live/lcm.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/lcm.example.com/privkey.pem;

    location /mqtt {
        proxy_pass https://127.0.0.1:9320;

        # WebSocket-Upgrade - ohne das kommt keine Verbindung zustande.
        proxy_http_version 1.1;
        proxy_set_header Upgrade    $http_upgrade;
        proxy_set_header Connection "upgrade";
        # Das Subprotokoll gehört durchgereicht (MQTT über WebSocket).
        proxy_set_header Sec-WebSocket-Protocol $http_sec_websocket_protocol;

        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # Die Verbindung bleibt offen. 60s (Default) kappt sie im Takt des
        # Keepalives; 1h ist reichlich und stört nichts.
        proxy_read_timeout  3600s;
        proxy_send_timeout  3600s;
        # Puffern bringt hier nichts und verzögert nur.
        proxy_buffering off;
    }
}
```

Läuft LCM intern ohne TLS (etwa im abgeschotteten Netz mit `--dev`), lautet
das Ziel `http://127.0.0.1:9320`. Bei internem Selbstsignat zusätzlich
`proxy_ssl_verify off;` - die Strecke Proxy → LCM ist dann ungeprüft, was nur
über Loopback oder ein vertrauenswürdiges Netz vertretbar ist.

### TCP-Passthrough mit nginx (empfohlen bei Selbstsignat)

Ohne TLS-Terminierung bleibt der Fingerprint-Pin intakt - der Proxy reicht
nur Bytes durch. Das gehört in den `stream`-Block, nicht in `http`:

```nginx
stream {
    server {
        listen 9320;
        proxy_pass 127.0.0.1:9320;
        proxy_timeout 1h;
    }
}
```

### Apache

Braucht `mod_proxy`, `mod_proxy_http` und **`mod_proxy_wstunnel`**:

```apache
<VirtualHost *:9320>
    ServerName lcm.example.com

    SSLEngine on
    SSLCertificateFile    /etc/letsencrypt/live/lcm.example.com/fullchain.pem
    SSLCertificateKeyFile /etc/letsencrypt/live/lcm.example.com/privkey.pem

    SSLProxyEngine on
    # Nur nötig, wenn LCM intern ein selbstsigniertes Zertifikat nutzt:
    SSLProxyVerify none
    SSLProxyCheckPeerName off

    # wss:// statt https:// - sonst wird der Upgrade nicht durchgereicht.
    ProxyPass        /mqtt wss://127.0.0.1:9320/mqtt
    ProxyPassReverse /mqtt wss://127.0.0.1:9320/mqtt

    # Wie bei nginx: die Verbindung bleibt offen.
    ProxyTimeout 3600
</VirtualHost>
```

### Caddy

Caddy erkennt den Upgrade selbst und hat keine kurzen Lesetimeouts:

```caddy
lcm.example.com:9320 {
    reverse_proxy https://127.0.0.1:9320 {
        # Nur bei internem Selbstsignat:
        transport http {
            tls_insecure_skip_verify
        }
    }
}
```

### Traefik

```yaml
http:
  routers:
    lcm-agent:
      rule: "Host(`lcm.example.com`) && Path(`/mqtt`)"
      service: lcm-agent
      tls: {}
  services:
    lcm-agent:
      loadBalancer:
        servers:
          - url: "https://127.0.0.1:9320"
serversTransports:
  lcm-agent:
    insecureSkipVerify: true   # nur bei internem Selbstsignat
```

### Die Weboberfläche hinter dem Proxy

Der UI-Port ist ein gewöhnlicher HTTPS-Dienst, braucht aber an zwei Pfaden
WebSocket-Weiterleitung: für die Web-Konsole (`/api/v1/servers/<id>/terminal`)
und den Ereigniskanal (`/api/v1/events`), über den die Oberfläche live bleibt.
Ohne die Weiterleitung fehlen Konsole und Live-Anzeige (die nginx-Beispiele
stehen unter [Reverse-Proxy & Absicherung von außen](/guides/reverse-proxy/#nginx)).
Diese Dinge gehören eingestellt (Adressmodus A,
[Öffentliche Adressen & Adressmodus](/guides/adressen/#modus-a-hinter-einem-reverse-proxy)):

- **`public_base_url`** unter *Einstellungen → Allgemein*. Aktivierungs- und
  Rücksetz-Links werden daraus gebaut - ohne die Angabe zeigen sie auf die
  interne Adresse, die von außen niemand erreicht.
- **Adresse für Agenten** (`public_agent_url`), ebenfalls unter
  *Einstellungen → Allgemein*, wenn der Proxy den Agent-Port unter eigenem
  Namen veröffentlicht (etwa `https://agent.example.com`). Der Assistent
  *Server hinzufügen* baut den `enroll`-Befehl dann mit dieser Adresse statt
  mit Host und Agent-Port der Oberfläche. Für die MCP-Schnittstelle gibt es
  dort das gleiche Feld (`public_mcp_url`).
- **`X-Forwarded-For`** durchreichen und in LCM `trust_proxy_header` setzen
  **samt** `trusted_proxies` (die Adresse des Proxys), sonst sieht die
  IP-Allowlist und die Sperre nach Fehlversuchen nur die Adresse des Proxys.
  Das gilt auch für den Agent-Port: Seine Bremse gegen Verbindungsfluten zählt
  je Client-Adresse - hinter einem Proxy ohne die Liste teilten sich alle
  Agents ein Kontingent. Alles Weitere zur Oberfläche hinter dem Proxy:
  [Reverse-Proxy & Absicherung von außen](/guides/reverse-proxy/).

### Prüfen, ob es trägt

```sh
# Erreicht der Upgrade den Server? Erwartet wird 101 Switching Protocols.
curl -isk -o /dev/null -w '%{http_code}\n' \
  -H "Connection: Upgrade" -H "Upgrade: websocket" \
  -H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" \
  -H "Sec-WebSocket-Protocol: mqtt" \
  https://lcm.example.com:9320/mqtt
```

Danach am Agent-Server `lcm-agent enroll …` ausführen: Der Verbindungstest
läuft vor jeder Installation und meldet einen Proxy-Fehler sofort im Klartext,
statt ihn im Dienst-Log zu vergraben.

## Web-Konsole

Eine interaktive Shell auf einem Server, im Browser - erreichbar über die
Schaltfläche **Terminal** ganz links in der Aktionsleiste der Server-Detailseite.

Die Konsole ist an zwei Stellen begrenzt, und beide greifen unabhängig
voneinander:

| Ebene | Wirkung |
|---|---|
| **Berechtigung `servers:console`** | regelt, WER sie benutzen darf; im Auslieferungszustand allein `admin` |
| **Servereinstellungen → Zugang → „Konsole abschalten“** | schaltet sie für EINEN Server ab |

Einen dritten, globalen Schalter gibt es nur in den gespeicherten Einstellungen
(`terminal_enabled`, Vorgabe an): Weder die Oberfläche noch die REST-API
bieten ihn an.

Die Berechtigung ist bewusst von `servers:write` getrennt: Wer Server
konfigurieren darf, soll damit nicht automatisch eine Root-Shell auf allen
bekommen. Aus demselben Grund verlangt auch der Schalter je Server das
Konsolen-Recht - sonst könnte sich ein Verwalter freischalten, was ihm nicht
zusteht.

Ist die Konsole für einen Server abgeschaltet, verschwindet nicht nur die
Schaltfläche: Der Server weist auch direkte Aufrufe ab. Ohne Shell geht es
ohnehin nicht - auf Demo-Servern, Synology-DSM-Geräten und auf Servern in
Wartung wird die Konsole gar nicht erst angeboten.

### Konsole auf Agent-Servern

Auf Agent-Servern läuft die Konsole durch die Agent-Verbindung, es braucht
also keinen eingehenden SSH-Port. Der Agent öffnet eine **Login-Shell als root**
in einem Pseudo-Terminal; Berechtigung, Schalter, Konsolen-Limit, Audit und
Mitschnitt gelten wie bei SSH. Voraussetzung ist ein `lcm-agent` ab 2.2 - ältere
Agents melden die Fähigkeit nicht, die Schaltfläche ist dann ausgegraut mit dem
Hinweis, den Agent zu aktualisieren.

Der Betreiber des Servers kann die Konsole dort selbst abschalten, unabhängig
von LCM:

```sh
sudo lcm-agent terminal off     # abschalten
sudo lcm-agent terminal on      # wieder erlauben (Standard)
sudo lcm-agent terminal status
```

Der Schalter ist die Datei `/etc/lcm-agent/terminal-off`. Er gilt sofort, auch
offene Konsolen enden bei der nächsten Eingabe. LCM zeigt ihn nach dem nächsten
Verbindungsaufbau des Agents an (sofort: `systemctl restart lcm-agent`).

### Sitzungen

- **Offene Konsolen sind sichtbar**: Serverliste und Server-Detail zeigen das
  Kennzeichen **„Konsole offen"** samt Benutzer und Beginn - so weiß jeder,
  dass dort gerade jemand von Hand arbeitet.
- **LCM arbeitet weiter**: Eine Konsole hat eigene Verbindungsplätze (zwei je
  Server) und blockiert keine Zeitpläne, Updates oder Aktionen. Treffen
  apt-Läufe aufeinander, wartet LCM auf die Paketverwaltung (siehe
  [APT-Cache](/guides/apt-cache/#wenn-apt-belegt-ist)).
- **Ende**: *Beenden*, Schließen des Fensters, `exit` in der Shell oder
  **15 Minuten ohne Eingabe** trennen die Sitzung samt SSH-Verbindung (beim
  Agent: samt Shell; reißt die Agent-Verbindung ab, endet sie ebenfalls). Danach
  muss die Konsole neu geöffnet werden. Öffnen und Schließen stehen im
  Audit-Log, die Sitzung selbst im SSH-Protokoll.
- **Entzug**: Eine offene Konsole endet, sobald ihr Inhaber sie nicht mehr
  öffnen dürfte - Konto gesperrt oder gelöscht, abgemeldet oder Browser-Sitzung
  abgelaufen, Passwort geändert oder Wechsel erzwungen, 2FA Pflicht, aber nicht
  eingerichtet, API-Schlüssel widerrufen, Konsolen-Recht oder Server-Gruppe
  entzogen, Konsole abgeschaltet, Server in Wartung. Änderungen
  über Oberfläche und REST-API wirken sofort, alles andere spätestens nach
  10 Sekunden; die Konsole nennt den Grund.

## Enrollment-Token

Das Token ist das **dauerhafte** Credential des Agents (wie ein API-Key). Es
kodiert drei Teile - die **Agent-ID** (UUID), ein **Secret** und den
**Zertifikats-Fingerprint**. **At rest** speichert LCM nur den SHA-256-**Hash**
des Secrets plus einen kurzen Prefix (die ersten 12 Zeichen, für die
Wiedererkennung in der UI) - der Klartext wird **einmalig** bei der Erzeugung
angezeigt und ist danach nicht mehr abrufbar.

Beim Connect authentifiziert sich der Agent am eingebetteten MQTT-Broker mit
**Agent-ID + Secret**; der Broker vergleicht den Hash constant-time. Eine
strikte ACL sperrt jeden Agent auf sein **eigenes Topic-Subtree** (er darf nur
sein Kommando-Topic abonnieren und nur auf seine eigenen Ergebnis-/Inventar-
Topics schreiben). Der `GET /mqtt`-Upgrade ist zusätzlich per-IP
ratenbegrenzt (10 Versuche/Minute).

## Agent-Server anlegen

*Server hinzufügen → Modus **Agent***: nur einen Namen vergeben. LCM legt den
Server (zunächst offline) an und erzeugt das Enrollment-Token. Die Oberfläche
zeigt die passenden Befehle:

1. **Repository einrichten** (`curl … | sudo sh`) - entfällt, wenn schon
   vorhanden.
2. **Agent installieren.** Aus der Paketquelle, die der Befehl davor eingerichtet
   hat - mit der Paketverwaltung des Servers (ab LCM 2.4 bietet die Oberfläche das System zur Auswahl):

   ```sh
   sudo apt install lcm-agent                                         # Debian, Ubuntu
   sudo dnf install --setopt=disable_excludes=techeve-lcm lcm-agent   # RHEL, Fedora, Rocky, Alma
   sudo zypper install lcm-agent                                      # openSUSE Leap, Tumbleweed
   sudo apk add lcm-agent                                             # Alpine
   sudo pacman -Syu lcm-agent                                          # Arch
   ```

   Der Agent ist ein statisches Go-Binary ohne Abhängigkeiten; das Paket legt
   nur ihn und seine systemd-Unit (unter Alpine ein OpenRC-Skript) ab. Wer gar kein Paket will, lädt das nackte
   Binary aus LCM selbst (`GET /api/v1/agent/download/<arch>`).
3. **Dienst einrichten** (`sudo lcm-agent enroll <agent-url> -`) - die
   `<agent-url>` zeigt auf den **Agent-Port**, z. B.:

   ```sh
   sudo lcm-agent enroll https://lcm.example.com:9320 -   # fragt nach dem Token
   ```

Alternativ ohne Repository: Das Binary wird per `curl` direkt vom LCM-Server
geladen (über den **UI/REST-Port**), das anschließende `enroll` verwendet
wiederum den **Agent-Port**.

Nach dem Enroll verbindet sich der Agent ausgehend, der Server geht **online**,
LCM übernimmt die gemeldete Agent-Version ins Inventar und der erste System-Scan
startet automatisch (sobald der Agent sein Kommando-Topic abonniert hat). Trennt
sich der Agent, geht der Server offline. Neue Kommandos scheitern sofort (statt in
einen Timeout zu laufen). Ein bereits laufendes Kommando eines Agents ab 2.4
läuft auf dem Server weiter, auch wenn die Verbindung abreißt oder der Agent neu
startet: LCM wartet auf seine Rückkehr und bekommt das Ergebnis dann nachgereicht.
Angehalten wird es nur, wenn Sie den Job ausdrücklich abbrechen. Ab LCM 2.4 und Agent 2.4 gilt: Startet LCM selbst
neu (etwa bei einem LCM-Update), während ein Kommando läuft, steht der Job zunächst
als unterbrochen da, und der Server ist wieder frei. Sobald sich der Agent meldet,
trägt LCM sein Ergebnis (Erfolg oder Fehler, Exit-Code und Ausgabe) in diesen Job
nach; weitere Schritte des Jobs laufen dann nicht mehr, der nächste Scan bringt den
Bestand auf Stand. Ältere Agenten
(vor 2.4) lassen laufende Kommandos bei einer Trennung
scheitern; ein Update des Agents behebt das. Hinweis: Mit einem älteren
LCM-Server scheitert der Aufruf bei einer Trennung weiterhin, das Kommando läuft
auf einem neuen Agent aber weiter - ein erneuter Versuch kann es dann zweimal
ausführen.

## Agent aktualisieren

Gilt ab LCM 2.4. Die Sperre unter apt und der Rückfall setzen außerdem Agent 2.4 voraus.

Der Agent ist oft der einzige Zugang zu einem Server. Deshalb aktualisiert er sich
nie von selbst und nicht nebenbei: Ab Agent 2.4 sperrt sich das Paket `lcm-agent`
gegen ein gewöhnliches Systemupdate (auch gegen `unattended-upgrades`; unter dnf, zypper, apk
und pacman gilt das schon seit 2.3.2). Eine neue
Version kommt nur auf Anweisung von LCM - per Knopf oder über eine Regel der Gruppe.
Auf welchen Systemen das geht und was dort getestet ist, steht unter
[Unterstützte Systeme](/reference/supported-systems/#lcm-agent). Wie sich das Paket
hält, hängt von der Paketverwaltung ab:

| Paketverwaltung | Halten | LCM installiert mit |
| --- | --- | --- |
| apt (ab Agent 2.4) | Pin in `/etc/apt/preferences.d/lcm-agent` | `apt-get install lcm-agent=<Version>` |
| dnf | `exclude=lcm-agent` in der Paketquelle `techeve-lcm` | `dnf install --setopt=disable_excludes=techeve-lcm lcm-agent-<Version>` |
| zypper | Paketsperre (`zypper addlock`) | Sperre lösen, `zypper install --oldpackage lcm-agent=<Version>`, Sperre setzen |
| apk | `lcm-agent=<Version>` in `/etc/apk/world` | `apk add lcm-agent=<Version>` |
| pacman | `IgnorePkg = lcm-agent` in `/etc/pacman.conf` | `pacman -S` bzw. `pacman -U` (beides setzt sich über `IgnorePkg` hinweg) |

Unter pacman führt die Datenbank der Paketquelle nur die neueste Version; ältere
Dateien liegen im Verzeichnis der Quelle, und LCM holt sie bei Bedarf mit
`pacman -U` (die Signatur prüft pacman). Die Versionen schreiben die Paketformate
verschieden (`2.4.0~beta.1`, apk `2.4.0_beta1`, Arch `2.4.0beta.1`); LCM rechnet
sie um.

**Zielversion.** LCM bestimmt sie, nicht apt: die **höchste Version, die die
Paketquelle des Servers führt und die zur Feature-Reihe von LCM passt, samt aller
Bugfixes darin.** LCM 2.3.0 zieht den Agent also auf 2.3.7, aber nie auf 2.4.0. Es
gibt nur einen Agent für alle Kanäle; auch Server eines Enterprise-LCM nutzen ihn. So
kommt ein Agent-Fix auch auf Server, deren LCM ihn selbst noch nicht hat, etwa weil
der Enterprise-Kanal hinterherhängt. Eine höhere Feature-Reihe als LCM bekommt der
Agent nie. Ein LCM in einer Vorabversion (Beta) nimmt Agenten genau bis zu seiner
eigenen Version.

| LCM | Quelle führt | Agent wird |
| --- | --- | --- |
| 2.3.0 (stabil) | 2.2.1, 2.3.0, 2.3.4, 2.4.0 | 2.3.4 |
| 2.2.0 (Enterprise, hinter Community) | 2.2.0, 2.2.1, 2.3.0 | 2.2.1 |
| 2.3.0 (stabil) | 2.3.0\~beta.4, 2.2.1 | 2.2.1 (ein stabiles LCM nimmt nie eine Vorabversion) |
| 2.4.0-beta.2 (Beta) | 2.3.0, 2.4.0\~beta.1, 2.4.0\~beta.3 | 2.4.0\~beta.1 |
| 2.3.0 | Agent steht schon auf 2.3.4 | keine Änderung |
| 2.3.0 | Agent steht auf 2.5.0 | keine Änderung - der Agent ist neuer als LCM, aktualisieren Sie LCM |

Ein Agent wird nie abwärts gezogen.

**Per Knopf.** In der Detailansicht eines Agent-Servers zeigt **Agent aktualisieren**
zuerst, was geschieht (installiert, Zielversion, Wirkung), und fragt nach. Der Knopf
steht im Band „Agent veraltet" und - bei einem Agent hinter LCM - in der Knopfleiste.
Er braucht das Recht `servers:write`.

**Der Job** (`Agent aktualisieren`) läuft wie jeder andere über den Agent:

1. Paketlisten erneuern, die Versionen von `lcm-agent` lesen.
2. Zielversion wählen. Steht der Agent schon darauf, endet der Job ohne Änderung.
3. Genau diese Version installieren (unter apt wartet LCM auf belegte apt-Sperren und
   schließt angebrochene Installationen ab) und die installierte Version zurücklesen.
   Meldet die Paketverwaltung eine andere, endet der Job sofort als fehlgeschlagen.
4. Warten, bis sich der Agent mit der neuen Version meldet. Er wechselt selbst auf das
   neue Programm, sobald er nichts mehr zu tun hat (frühestens nach 30 Sekunden;
   offene Web-Konsolen halten den Wechsel bis zu 30 Minuten auf). LCM wartet bis zu
   45 Minuten. Der Server bleibt in dieser Zeit für andere Aktionen
   gesperrt.
5. Ein Kommando über den neuen Agent schicken: Verbunden heißt noch nicht antwortbereit.

Erst danach gilt der Job als erfolgreich. Kommt der Agent nicht zurück, endet der Job
nach 45 Minuten als fehlgeschlagen; meldet er einen Rückfall, steht er sofort als
fehlgeschlagen da (siehe [Wenn das Update scheitert](#wenn-das-update-scheitert)).

**Quelle.** Auf den verwalteten Servern kommt `lcm-agent` immer aus der
**Community-Quelle**, die die Einrichtung am Server angelegt hat (`setup.sh`);
der Enterprise-Kanal führt kein `lcm-agent` und wird nur auf dem
LCM-Server selbst eingerichtet. Das Update braucht daher keine zusätzliche Quelle,
auch nicht bei einem Enterprise-LCM. Hat ein Server die Beta-Quelle eingerichtet, kann
ein Beta-LCM auch Beta-Agenten wählen.

**Nur aus der Techeve-Quelle.** Führt eine andere Paketquelle des Servers auch
`lcm-agent`, zählen ihre Versionen nicht. Als Techeve-Quelle gilt `repo.techeve.de`,
auch über den APT-Cache von LCM. Käme die passende Version von einer fremden Quelle,
wird nichts installiert, und Dialog und Job nennen die Quelle:

- **dnf** schaltet die fremde Quelle für diesen einen Aufruf ab.
- **zypper** installiert gezielt aus der Techeve-Quelle (`--from`).
- **apt** und **apk** können die Quelle nicht wählen: Führt eine fremde Quelle
  dieselbe Version, bricht LCM ab.
- **pacman** installiert ohnehin nur aus dem Repo `techeve`.

Lokale Quellen (`file:`, Verzeichnisse) gelten als fremd. Lässt sich die Herkunft
nicht feststellen, läuft das Update wie bisher, und der Job vermerkt es. Nutzt du
einen eigenen Spiegel, trage seinen Hostnamen unter **Einstellungen → Allgemein →
Mit Agent verwenden → Weitere Agent-Quellen** ein, einen je Zeile (Recht
`settings:manage`).

**Voraussetzungen.** Das Paket muss über die Paketverwaltung des Servers (apt, dnf,
zypper, apk oder pacman) aus der Techeve-Quelle installiert sein: Ein von Hand
kopierter Agent (`/usr/local/bin/lcm-agent`) lässt sich nicht aus LCM aktualisieren -
der Dialog nennt den Grund. Das Gleiche gilt für Systeme mit `yum` ohne `dnf`
(CentOS 7, Amazon Linux 2): Der Agent läuft dort, wird aber von Hand aktualisiert.
Die Mindestversion des Agents ist 2.0.0; darunter bietet LCM nur noch das
Aktualisieren an. Agenten ab 2.0.0 arbeiten weiter, Funktionen, die erst ein neuerer
Agent kann, sind ausgegraut.

### Wenn das Update scheitert

Gilt ab LCM 2.4 und Agent 2.4.

Ein defektes neues Programm kann sich nicht selbst zurückrollen. Deshalb liegt der
Rückfall (Rollback) im Startskript des Dienstes: Es hält das vorige, bewährte Programm bereit
und startet es, wenn das neue nicht gesund wird. Das passiert in zwei Fällen:

- Das neue Programm **stürzt wiederholt ab** (drei Starts in Folge ohne „gesund“).
  Das zeigt sich nach etwa einer halben Minute.
- Es läuft, wird aber **nicht rechtzeitig bereit** (nach 5 Minuten ohne
  Verbindung zu LCM). Das zeigt sich nach sechs bis sieben Minuten.

Der Agent meldet den Rückfall mit der gescheiterten und der laufenden Version.
Danach:

- Der Job steht als **fehlgeschlagen** im Verlauf, mit dem Grund („stürzte
  wiederholt ab“ oder „wurde nicht rechtzeitig bereit“).
- LCM gleicht das Paket an das laufende Programm an. Sonst führte die
  Paketverwaltung die gescheiterte Version, und ein neuer Versuch hielte den Agent
  für aktuell. Steht die laufende Version nicht mehr in der Quelle, bleibt der
  Paketstand, wie er ist; der Agent läuft trotzdem.
- Die Status-Pille des Servers zeigt den Befund „Agent-Update gescheitert“, im
  Serverdetail steht ein Band mit **Erneut versuchen** (siehe
  [Agent-Status und Befunde](#agent-status-und-befunde)). Der Knopf braucht das Recht
  `servers:write` und startet denselben Job noch einmal.
- Der Befund bleibt, bis ein Update auf eine andere Version gelingt; auch ein
  Neustart des Agents löscht ihn nicht. **Erneut versuchen** räumt ihn vor dem
  Versuch weg.
- Eine Regel der Gruppe lässt den Server aus und hält an (siehe unten).

Nicht jeder Ausfall führt zum Rückfall. Der Agent rollt nur zurück, wenn es ein
anderes voriges Programm gibt, LCM vom Server aus erreichbar ist und LCM ihn nicht
abgewiesen hat (Token widerrufen, Server gelöscht, Agent-Zugang aus): Sonst läge es am
Netz oder an LCM, nicht am neuen Programm. Dann meldet sich der Agent nicht zurück, und
der Job endet nach 45 Minuten. Dasselbe gilt für Agenten vor 2.4, die keinen Rückfall
melden können. In jedem dieser Fälle hilft das Journal des Servers
(`journalctl -u lcm-agent`) und [`lcm-agent status`](#lcm-agent-status-auf-dem-server).

### Regel der Gruppe: automatisch aktualisieren

Gilt ab LCM 2.4.

Unter **Gruppen → Übersicht → Agent-Updates** lässt sich festlegen, dass LCM die
Agenten einer Gruppe selbst nachzieht. **Aus** ist die Vorgabe. Ist die Regel an:

- **Zeitfenster** wie bei den Zeitplänen: Beginn als Cron-Ausdruck (Vorgabe 03:00)
  und Länge in Minuten. Die Server beginnen gleichmäßig verteilt im Fenster.
- **Der erste Server geht voraus:** Jeder Lauf beginnt mit einem Server der Gruppe
  (immer derselbe, nach Namen). Sein Job sieht nach, was die Quelle bietet, auch einen
  neuen Bugfix, während LCM auf seiner Version bleibt. Danach kommen nur die Server
  dran, deren Agent darunter liegt; gibt es nichts Neues, bleibt es bei diesem einen
  Job.
- **Gestaffelt** (Vorgabe): Der Rest folgt erst, wenn sich der erste Server mit der
  neuen Version zurückgemeldet hat und auf Kommandos antwortet, und höchstens bis zu
  der Version, die er erreicht hat.
- **Anhalten:** Scheitert der erste Server einer gestaffelten Regel oder meldet ein
  Server ein Rollback, läuft
  die Regel für diese LCM-Version nicht weiter. **Fortsetzen** (oder Speichern der
  Regel) hebt die Sperre auf, ebenso eine neue LCM-Version. Server, die zurückgerollt
  sind, lässt die Regel aus, bis sie sich jemand angesehen hat; ebenso Server, die
  gerade offline oder in Wartung sind.
- **Nach einem LCM-Update:** Mit der neuen LCM-Version dürfen die Agenten nachziehen.
  Läuft gerade ein Fenster, beginnt der Lauf wenige Minuten nach dem Start von LCM
  (die Agenten verbinden sich dann neu); sonst übernimmt das nächste Fenster.
- **Jetzt ausführen** startet einen Lauf sofort, unabhängig vom Fenster.

Die Regel braucht das Recht `rules:manage`; wer die Gruppe nur sehen darf, sieht die
Einstellung und den Stand des letzten Laufs. Die Jobs erscheinen wie gewohnt unter
**Jobs**.

## Agent-Status und Befunde

Gilt ab LCM 2.4, mit Ausnahme von „Keine Verbindung zum Server möglich“.

Ein Server hat genau **eine Status-Pille** (Berechnung:
[Status-Berechnung](/guides/status/)). Befunde zum Agent gehen als Grund in sie ein,
mit Text; daneben gibt es keine zweite Anzeige. Im Serverdetail steht zusätzlich ein
Band mit dem passenden Knopf.

| Befund | Pille | Bedeutung | Was tun |
| --- | --- | --- | --- |
| Keine Verbindung zum Server möglich | rot | Der Agent ist getrennt, der Server offline. | Auf dem Server `lcm-agent status` und `systemctl status lcm-agent` ansehen, dann Netz, Proxy und Agent-Port prüfen. |
| Agent zu alt | rot | Der Agent liegt unter der Mindestversion 2.0.0. LCM bietet nur noch **Agent aktualisieren** an. | Agent aktualisieren. |
| Agent-Update gescheitert | gelb | Das letzte Update ist zurückgerollt, der Agent läuft auf seiner vorigen Version (siehe [Wenn das Update scheitert](#wenn-das-update-scheitert)). | Journal des Servers ansehen, dann **Erneut versuchen**. |
| Agent veraltet | gelb | Der Agent kennt Funktionen nicht, die LCM anbietet. Was er nicht kann, ist ausgegraut. | Agent aktualisieren. |
| Agent neuer als LCM | gelb | Der Agent ist neuer als dieses LCM. LCM bietet nur an, was es selbst kennt. | LCM aktualisieren. |
| Verbindung instabil | gelb | Der Agent wurde in der letzten Stunde öfter als fünfmal ungewollt getrennt (Netzfehler, ausbleibendes Lebenszeichen, doppelte Verbindung). Gewollte Trennungen zählen nicht. | Netz, Proxy-Timeouts (siehe [Hinter einem Reverse-Proxy](#hinter-einem-reverse-proxy)) und Journal prüfen, auf dem Server `lcm-agent status` ansehen. |

Ist der Agent zugleich unter der Mindestversion und zurückgerollt, gilt „Agent zu
alt“. Sonst ersetzt „Agent-Update gescheitert“ den Befund „Agent veraltet“: Er sagt,
warum der Agent hinterherhinkt. Die Verbindungsbilanz zählt LCM seit seinem Start;
ein Neustart von LCM setzt sie zurück.

### `lcm-agent status` auf dem Server

Gilt ab Agent 2.4.

Wenn LCM den Agent nicht erreicht, hilft die Sicht von der anderen Seite. Auf dem
Agent-Server zeigt

```sh
lcm-agent status
```

Verbindung, laufende Jobs und Update-Stand des Dienstes, ohne `sudo`:

```text
lcm-agent:         2.4.0
Connection:        connected for 3 h
Last contact:      4 s ago
Reconnects:        2 since start
Last disconnect:   3 h ago - <Grund>
Jobs:              none
Binary:            proven
```

- **Connection** und **Last contact**: ob der Agent gerade mit LCM verbunden ist und wann
  LCM sich zuletzt gemeldet hat (Verbindung, Ping oder Kommando).
- **Reconnects** und **Last disconnect**: wie oft er sich seit dem Start neu verbunden hat
  und warum die letzte Verbindung endete.
- **Jobs**: laufende Kommandos und fertige, deren Ergebnis LCM noch nicht bestätigt hat.
- **Binary**: *proven*, oder *unproven*, wenn das Programm neu aus einem Update kommt und
  noch keine Verbindung eine Minute am Stück gehalten hat. Erst danach ersetzt es das
  vorige Programm als Rückfall. Nach einem Rückfall steht zusätzlich eine Zeile
  *Rolled back* mit gescheiterter und laufender Version.

Die Ausgabe ist englisch, auf einem System mit deutscher Spracheinstellung deutsch.
`lcm-agent status --json` gibt die Rohdaten aus.

Der Dienst schreibt den Stand alle 10 Sekunden und bei jedem Wechsel in die Datei
`/run/lcm-agent/status.json`; das Verzeichnis `/run/lcm-agent` legt der Dienst (systemd
oder OpenRC) an. Die Datei enthält keine Geheimnisse und ist für alle lesbar. Das Kommando
liest nur sie, es öffnet keinen Zugang zum Agent. Unter systemd bleibt sie bei einem
automatischen Neustart erhalten, sodass nach einem Absturz der letzte Stand lesbar ist, und
verschwindet bei einem gewollten Stopp.

Ist die Datei älter als 30 Sekunden, schreibt der Agent sie nicht mehr: Das Kommando
sagt, dass er vermutlich nicht läuft, und zeigt den zuletzt bekannten Stand. Fehlt die
Datei, meldet es das ebenfalls. In beiden Fällen endet es mit einem Fehlercode, was sich in
Skripten abfragen lässt.

## Agent-Token erneuern

Über **Agent-Token erneuern** lässt sich das Credential ersetzen (z. B. bei Verlust
oder Verdacht auf Kompromittierung): Das alte Secret wird **sofort** ungültig, die
aktive Sitzung getrennt, und der Agent muss mit dem neuen Token erneut enrollt
werden. Der neue Klartext wird wieder nur einmal angezeigt.

Läuft gerade ein Befehl von LCM auf dem Server, hält das Trennen ihn nicht an. Der
Job gilt als gescheitert und nennt den Grund, der Befehl kann auf dem Server
weiterlaufen. Dasselbe gilt, wenn du den Agent-Zugang ausschaltest
oder die erlaubten Netze so einengst, dass der Agent nicht mehr dazugehört.

Liegen auf dem Server Linux-Benutzer der System-Gruppe, stellt das neue Token
nur ein Admin aus, siehe
[Freigabe für die System-Gruppe](/guides/linux-users/#freigabe-für-die-system-gruppe).

## Was am Agent-Server anders ist

LCM meldet sich an einem Agent-Server nicht per SSH an. Was an dieser Verbindung
hängt - Key-Rotation, Reconnect, Portscan von außen - ist
dort ausgeblendet bzw. wird mit einem klaren Hinweis abgewiesen. Den sshd des
Servers verwaltet LCM trotzdem: SSH-Härtung, Root-Login, SSH-Port und SSH-2FA
laufen als Skript über den Agent. Die Unterschiede:

- **Entfernen mit Bereinigung:** LCM entfernt die verteilten Konten und Profile,
  die APT-Cache-Einstellung und den CrowdSec-Zugang (siehe
  [Sicherheitsmodell](/reference/security-model/)) über den Agent, der dafür
  verbunden sein muss. Der Agent bleibt installiert,
  `lcm-agent uninstall` entfernt ihn.
- **Portwechsel:** LCM liest den aktuellen Port vom Server, verlangt einen freien
  neuen Port und prüft danach auf dem Server selbst, ob sshd dort lauscht. Ob der
  Port von außen erreichbar ist (Firewall oder NAT davor), sieht LCM über den
  Agent nicht. Steht der Port in `sshd_config` selbst oder einem fremden Drop-in,
  bricht LCM ab: Port-Zeilen addieren sich, sshd lauschte sonst weiter auch auf
  dem alten Port.
- **SSH-Härtung:** Sie bricht ab, wenn auf dem Server kein SSH-Schlüssel
  hinterlegt ist (root, `/home/*`, oder ein `AuthorizedKeysCommand`) - sonst käme
  danach niemand mehr per SSH herein.
- **SSH-2FA** nimmt keinen Benutzer aus, auch root nicht. Statt der
  Aussperr-Probe prüft LCM die wirksame Konfiguration (`sshd -T`).

Der Agent läuft als **Root-Dienst** auf dem Zielsystem
(kein sudo-Wrapper nötig); alle übrigen Funktionen - Scans, Paket-Updates,
Docker-Monitoring, Firewall, DNS, Sicherheits-Tools - laufen unverändert über den
Agent-Transport. Auch die SSH-Protokollierung (Recorder) und die Kommando-Limits
(ConnLimiter, Job-Watchdog, Job-Abort) greifen genau wie beim SSH-Transport. Der
Agent meldet dabei alle 30 Sekunden, dass ein laufendes Kommando noch arbeitet -
darüber unterscheidet der Watchdog ein langsames Update von einem hängenden.
