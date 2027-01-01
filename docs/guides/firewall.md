---
sidebar:
  order: 14
title: Firewall (ufw / firewalld / nftables)
description: Multi-Distro-Firewall mit detaillierten Regeln und Port-Vorschlägen.
---

LCM verwaltet die Host-Firewall jedes Servers - mit dem Werkzeug, das zur
Distribution passt, und detaillierten Freigabe-Regeln (Port, TCP/UDP,
IP-Version, erlaubte Quellen, Bemerkung).

## Backend je Distribution

| Distribution | Firewall-Werkzeug |
| --- | --- |
| Ubuntu | **ufw** |
| RHEL, Rocky, AlmaLinux, Fedora, CentOS Stream, openSUSE/SLES | **firewalld** |
| Debian, Arch, Alpine | **nftables** (direkt, LCM-eigene Tabelle) |
| andere Distributionen | ufw (Standard) |

**Konfliktprüfung:** Vor einer Installation prüft LCM immer, ob bereits ein
anderes Firewall-Werkzeug installiert ist. Ist eines vorhanden, wird **dieses**
verwendet - LCM installiert nie eine zweite Firewall neben einer bestehenden
(zwei Paketfilter bekämpfen sich). Ist keines vorhanden, installiert LCM das
vorgesehene Werkzeug automatisch.

## Regeln

Server-Detail → **Firewall**. Jede Regel besteht aus:

- **Port** (1-65535),
- **Protokoll** - TCP oder UDP,
- **IP-Version** - IPv4, IPv6 oder beide,
- **Erlaubte Quellen** (optional) - benannte Allowlists und/oder eigene
  IPs/Netze (CIDR); ohne Auswahl gilt die Freigabe für alle Absender,
- **Bemerkung** (optional) - wofür ist diese Freigabe da. Wo das Werkzeug
  Kommentare kennt (ufw, nftables), steht sie auch im Regelsatz auf dem
  Zielsystem.

Der **SSH-Port ist immer freigegeben** (Aussperr-Schutz); alles andere wird
beim Aktivieren geblockt. Die Anwendung läuft als Job - inklusive
Installation des Werkzeugs, falls nötig, und Verifikation, dass die Firewall
danach wirklich aktiv ist.

### SSH-Regel (nicht löschbar, Quellen einstellbar)

Die SSH-Freigabe wird im Editor als **oberste, gesperrte Zeile** angezeigt -
mit dem tatsächlichen SSH-Port des Servers (auch wenn er von 22 abweicht). Sie
lässt sich **nicht löschen** (sonst würdest du dich aussperren); Port und
Protokoll sind schreibgeschützt. Einstellen lassen sich aber die **erlaubten
Quellen**: damit beschränkst du SSH auf bestimmte Absender-Adressen oder
-Netze. Leer = von überall erreichbar. Die Adresse, über die LCM den Server
erreicht, steht als Vorlage bereit - fehlt sie in der Liste, warnt der Editor,
denn damit sperrst du LCM selbst aus.

### Die Ports von LCM auf dem LCM-Host

Auf dem eigenen Host hält LCM beim Anwenden die Ports offen, auf denen es
gerade lauscht: Oberfläche, Agent und MCP nur, wenn sie eingeschaltet sind, der
gemeinsame Port, wenn er benutzt wird, und Port 80 für Let's Encrypt (HTTP-01).
Du musst sie nicht eintragen. Legst du für einen dieser Ports eine eigene Regel
an, etwa nur aus deinem Netz, gilt deine. Schaltest du später einen Dienst ein,
wende die Regeln neu an.

### Was der Server schon freigibt

Beim Aktualisieren liest LCM aus, was bei **ufw** und **nftables** eingehend
freigegeben ist. Solange noch keine Regeln gespeichert sind, stehen diese
Freigaben vorausgefüllt im Editor, bei nftables aus allen Tabellen samt
Protokoll, Quellen und Bemerkung. Prüfe die Liste vor dem ersten Anwenden.
Nicht übernommen werden Port-Bereiche ab 33 Ports und Ports, die nur ein
benanntes Set nennt.

Sperren deine eigenen nftables-Regeln schon alles, was sie nicht freigeben, zeigt
LCM **eigene Regeln** statt „inaktiv“, und der Hinweis auf die fehlende Firewall
entfällt. LCM verwaltet diese Regeln nicht. Schaltest du die Firewall in LCM ein,
gelten beide: Ein Port ist nur offen, wenn ihn deine Regeln und die von LCM freigeben.

### Vorschläge aus dem Port-Scan

Der Hardware-Scan inventarisiert die **lauschenden Dienste** des Servers
(`ss -tulnp`, TCP und UDP, ohne Loopback). Im Firewall-Dialog erscheinen sie
als Vorschlags-Chips - ein Klick übernimmt Port, Protokoll, IP-Version und den
Dienstnamen als Bemerkung in eine Regel.

Von Docker veröffentlichte Ports erscheinen **nicht** als Vorschlag, sondern
nur als Hinweis: Docker trägt seine Weiterleitungen selbst in den Paketfilter
ein und umgeht die Host-Firewall vollständig. Eine Regel darauf ändert an der
Erreichbarkeit nichts - sie würde nur vortäuschen, der Port sei durch LCM
geregelt. Soll ein solcher Port von außen zu sein, gehört die Bindung in die
Container-Veröffentlichung (`127.0.0.1:8080:80` statt `8080:80`).

## Eigenheiten je Backend

- **ufw** - deklarativer Neuaufbau (`ufw --force reset` → Regeln → enable).
  Eine reine IPv4-/IPv6-Freigabe wird über die Zieladresse `0.0.0.0/0` bzw.
  `::/0` ausgedrückt (ufw-Eigenheit); ohne Angabe gilt die Regel für beide.
  Steht in `/etc/default/ufw` `IPV6=no`, lehnt ufw reine IPv6-Freigaben ab;
  LCM lässt sie dann aus (Hinweis in der Job-Ausgabe) und setzt die
  IPv4-Teile. Ist SSH nur für IPv6-Quellen freigegeben, bricht LCM vor dem
  Neuaufbau ab, statt SSH auszusperren.
- **firewalld** - LCM verwaltet die **Default-Zone deklarativ**: alle Ports
  und Rich-Rules der Zone werden neu gesetzt (Freigaben mit Familie oder
  Quell-Einschränkung als Rich-Rules). Auch Zonen-*Services* (z. B. der
  vorkonfigurierte ssh-Service oder Cockpit) werden entfernt - sie ließen sonst
  mehr offen als konfiguriert; was wegfällt, steht in der Job-Ausgabe
  (`LCM: entfernt - …`). Port-Weiterleitungen, Quell-Ports und Protokolle
  bleiben stehen ([siehe unten](#fremde-freigaben-bei-firewalld)), ebenso das
  Zonen-Ziel. Masquerading und andere Zonen fasst LCM nicht an. Ein einziges `--reload`
  macht alles zugleich wirksam.
- **nftables** - LCM besitzt eine **eigene Tabelle `inet lcm`** und fasst
  fremde Tabellen (Docker, fail2ban, …) nie an. Der Regelsatz wird atomar
  ersetzt (eine Transaktion, kein regelloses Zeitfenster), vorab per `nft -c`
  geprüft und über `/etc/nftables.d/lcm.nft` + Include persistiert (systemd
  oder OpenRC/Alpine). Deaktivieren entfernt nur die LCM-Tabelle. Alpine und Arch
  bringen eine Grundkonfiguration mit, die fast alles sperrt. Gilt sie auf dem Server
  bisher nicht, lädt der Dienst beim Systemstart nur die Regeln von LCM. Hast du die
  Firewall dort vor LCM 2.5.5 eingeschaltet, wende sie vor dem nächsten Neustart
  einmal neu an: Sonst sperrt Alpine auch SSH.

:::note[Eingeschränkter Sudo-Modus]
Auch im eingeschränkten Modus sind alle drei Werkzeuge verwaltbar. **ufw** steht
auf der sudo-Whitelist; für **firewalld** und **nftables** (Dienststeuerung,
Dateien unter `/etc`) übernimmt der validierende `lcm-helper`. Er führt
dasselbe Skript wie der Voll-Modus aus, prüft aber jeden Parameter: bei
firewalld nur Port- und Rich-Rule-Freigaben in der erzeugten Form und beim
Entfernen nur Einträge, wie `firewall-cmd` sie ausgibt, bei nftables
nur Zeilen, wie LCM sie für die eigene Tabelle `inet lcm` erzeugt - fremde
Tabellen, `include` oder `flush` weist er ab.
:::

## Fremde Freigaben bei firewalld

Port-Weiterleitungen, Quell-Ports und Protokolle der Default-Zone setzt LCM nie
selbst. Sie lassen trotzdem etwas durch, etwa eine Weiterleitung von Port 80 auf
8080. LCM entfernt sie **nicht von selbst**, weil ein Dienst sie brauchen kann:

- Beim Anwenden bleiben sie stehen, die Job-Ausgabe nennt sie als offen
  (`LCM: offen - …`). Sie gelten nicht als Abweichung, eine Grundsatz-Regel
  wendet deshalb nicht ständig neu an.
- Beim Auslesen des Firewall-Zustands merkt LCM sie sich. Der Server wird gelb,
  und das Firewall-Fenster listet jede Freigabe.
- **Entfernen** nimmt genau diese Freigabe weg, nach Bestätigung mit
  Befehlsvorschau, dauerhaft und zur Laufzeit. Danach liest LCM neu aus; bleibt
  etwas stehen, scheitert der Job. Wiederherstellen kann LCM eine Freigabe
  nicht.
- Das Protokoll `tcp` (oder `6`) und TCP-Quell-Ports entfernt LCM nur, wenn der
  SSH-Port zusätzlich eigens freigegeben ist, zur Laufzeit und dauerhaft (Port,
  Rich-Rule für LCMs Adresse oder bei Port 22 der Dienst `ssh`), damit du dich
  nicht aussperrst; sonst wende zuerst die Firewall-Regeln an.
- Eine Weiterleitung, die den **SSH-Port** erfasst, zeigt LCM an, entfernt sie
  aber nicht: Darüber erreicht LCM den Server womöglich. Sie färbt den Server
  nicht gelb.

### Zonen-Ziel ACCEPT

Steht das Ziel (`target`) der Default-Zone auf `ACCEPT`, ist **jeder Port
offen**. Die Regeln von LCM begrenzen dann nichts. `default`, `DROP` und
`%%REJECT%%` sind unbedenklich.

- LCM liest das Ziel zur Laufzeit und im dauerhaften Stand. Steht eines davon
  auf `ACCEPT`, warnt das Firewall-Fenster.
- Anwenden und Grundsatz-Regeln ändern das Ziel nie. Sie nennen es in der
  Job-Ausgabe als offen.
- **Zurückstellen** setzt das Ziel nach Bestätigung mit Befehlsvorschau auf
  `default` und lädt firewalld neu. Regeln, die nur zur Laufzeit galten, gehen
  dabei verloren.
- Vorher muss der SSH-Port eigens freigegeben sein, zur Laufzeit und
  dauerhaft. Sonst bleibt das Ziel stehen: Wende zuerst die Firewall-Regeln an.
- Danach baut LCM eine neue SSH-Verbindung auf. Gelingt das nicht, stellt es
  das Ziel wieder auf `ACCEPT`.

LCM prüft nur die Default-Zone. Zonen, an die du Schnittstellen oder Quellen
selbst gebunden hast, bleiben außen vor.

Im eingeschränkten Modus braucht das einen aktuellen `lcm-helper`. Ist er
veraltet, verbinde den Server neu.

## Gruppen-Regel

Unter **Gruppen** lässt sich die Firewall als **Grundsatz-Regel** (Enforce)
definieren - mit demselben Regel-Editor. Bei jeder Verbindung prüft LCM den
Ist-Zustand (billiger Hash-/Set-Vergleich je Backend) und wendet den Regelsatz
nur bei Abweichung neu an; ein fehlendes Werkzeug wird dabei installiert.

:::note[Docker & Proxmox]
Von Docker **veröffentlichte Container-Ports** laufen an der Host-Firewall
vorbei (Docker filtert vor der INPUT-Kette - bei allen drei Backends). LCM
zeigt diese Ports am Server ehrlich an, greift aber bewusst nicht ein.
**Proxmox**-Systeme sind ausgenommen: dort verwaltet pve-firewall die Regeln.
:::

## Quell-Einschränkung: Allowlists und eigene IPs

Je Regel lassen sich die **erlaubten Quellen** einschränken - auf zwei Wegen,
die sich frei kombinieren lassen:

- **[IP-Allowlists](/guides/allowlists)** (gemeinsamer Pool): eine oder
  mehrere benannte Listen per Mehrfachauswahl wählen.
- **Eigene IPs/Netze**: einzelne IPv4-/IPv6-Adressen oder CIDR-Netze direkt
  in die Regel eintragen (komma- oder leerzeichengetrennt), z. B.
  `203.0.113.7, 10.0.0.0/24` - ohne dafür eine benannte Liste anzulegen.

Ist mindestens eine Quelle gesetzt, gibt die Regel den Port **nur für die
Vereinigung dieser Quell-IPs** frei - alle anderen Quellen werden geblockt.
Ohne Quellen gilt die Regel für alle. Umgesetzt als
`ufw allow … from …`, firewalld `source address="…"` bzw. nftables
`ip/ip6 saddr { … }`. Ändern sich die Listeninhalte, wendet die Firewall-
Grundsatz-Regel den Regelsatz beim nächsten Lauf automatisch neu an.

:::caution[Leere Quellen öffnen nie]
Löst die Quell-Einschränkung einer Regel zu **null IPs** auf (etwa weil die
referenzierte Allowlist geleert oder gelöscht wurde), wird die Regel beim
Anwenden **ausgelassen** - der Port bleibt zu. LCM macht aus einer
eingeschränkten Freigabe niemals stillschweigend eine offene.

Ausnahme SSH: Löst die Einschränkung der SSH-Freigabe zu null IPs auf, würde das
Auslassen dich aussperren. Dann bricht LCM ab, bevor es etwas ändert - beim
Anwenden, bei Regeln und beim Wechsel des SSH-Ports.
:::

## Gerenderte Regel-Beispiele

Damit greifbar wird, was LCM je Backend tatsächlich auf den Server schreibt,
hier dieselbe Regel-Absicht in allen drei Werkzeugen. Jedes Beispiel zeigt
die Zeile(n), die aus **einer** Regel im Editor entstehen.

### Ein einfacher Port (HTTP 80/tcp, alle Adressen, alle Quellen)

Regel: Port `80`, TCP, IP-Version *beide*, keine Quell-Einschränkung.

| Backend | Gerenderte Regel |
| --- | --- |
| ufw | `ufw allow proto tcp to any port 80 comment 'lcm'` |
| firewalld | `firewall-cmd --permanent --zone=<zone> --add-port=80/tcp` (einfache Freigabe, keine Rich-Rule) |
| nftables | `tcp dport 80 accept` |

### Nur IPv4 bzw. nur IPv6 (HTTPS 443/tcp)

Regel: Port `443`, TCP, IP-Version *IPv4* (bzw. *IPv6*).

| Backend | nur IPv4 | nur IPv6 |
| --- | --- | --- |
| ufw | `ufw allow proto tcp to 0.0.0.0/0 port 443 comment 'lcm'` | `ufw allow proto tcp to ::/0 port 443 comment 'lcm'` |
| firewalld | `rule family="ipv4" port port="443" protocol="tcp" accept` | `rule family="ipv6" port port="443" protocol="tcp" accept` |
| nftables | `meta nfproto ipv4 tcp dport 443 accept` | `meta nfproto ipv6 tcp dport 443 accept` |

ufw hat keine explizite Familien-Option und drückt eine reine v4-/v6-Freigabe
deshalb über die Wildcard-Zieladresse `0.0.0.0/0` bzw. `::/0` aus - ohne
Zieladresse gilt die Regel für beide Familien.

### Quell-Einschränkung (nur bestimmte Absender)

Regel: Port `443`, TCP, Quelle `203.0.113.7` (aus einer Allowlist oder als
eigene IP eingetragen).

| Backend | Gerenderte Regel |
| --- | --- |
| ufw | `ufw allow proto tcp from 203.0.113.7 to any port 443 comment 'lcm'` |
| firewalld | `rule family="ipv4" source address="203.0.113.7" port port="443" protocol="tcp" accept` |
| nftables | `ip saddr { 203.0.113.7 } tcp dport 443 accept` |

Mehrere Quellen ergeben bei **ufw** je Quelle eine eigene Zeile, bei
**firewalld** je Quelle (nach Familie getrennt) eine eigene Rich-Rule und bei
**nftables** ein zusammengefasstes Set (`ip saddr { a, b, c }`).

### Gemischt IPv4 + IPv6 in einer Regel

Regel: Port `443`, TCP, IP-Version *beide*, Quellen `203.0.113.7` **und**
`2001:db8:acab::1` (etwa eine Allowlist mit v4- und v6-Einträgen). LCM trennt
die Quellen sauber nach Adressfamilie - jede Zeile passt zu ihrer Familie:

| Backend | Gerenderte Regel(n) |
| --- | --- |
| ufw | `... from 203.0.113.7 to any port 443 ...` **und** `... from 2001:db8:acab::1 to any port 443 ...` |
| firewalld | `rule family="ipv4" source address="203.0.113.7" ...` **und** `rule family="ipv6" source address="2001:db8:acab::1" ...` |
| nftables | `ip saddr { 203.0.113.7 } tcp dport 443 accept` **und** `ip6 saddr { 2001:db8:acab::1 } tcp dport 443 accept` |

## Warum es keine Zieladresse gibt

Ein Paketfilter kennt zwei unabhängige Achsen, und sie werden leicht
verwechselt:

- **Zieladresse** (`to …` / `destination address` / `daddr`): auf **welcher
  lokalen Adresse** des Servers der Port überhaupt geöffnet wird.
- **Quelle** (`from …` / `source address` / `saddr`): **wer** (welche
  Absender-IP, welches Absender-Netz) auf den Port zugreifen darf.

LCM bietet nur die Quelle an. Der Grund ist die Praxis: Wer einen Dienst
„nur intern" erreichbar machen will, meint fast immer „nur aus dem internen
Netz" - also die Quelle. Zwei ähnlich klingende Felder nebeneinander verleiten
dazu, das falsche zu füllen, mit dem Ergebnis, dass ein Port für alle offen
steht, obwohl er eingeschränkt aussieht.

Wirklich verloren geht dabei nur ein Sonderfall: derselbe Absender darf einen
Dienst auf der einen lokalen Adresse erreichen, auf der anderen nicht. Wer das
braucht, bindet den Dienst selbst an die gewünschte Adresse (in seiner
Konfiguration) - das ist ohnehin die robustere Stelle dafür, weil sie auch
ohne Firewall gilt.
