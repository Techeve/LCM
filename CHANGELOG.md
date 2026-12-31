# Changelog

## v2.5.7-beta.1 - 2026-12-31

### 🐛 Bugfixes

- **anmeldung**: Die Anmeldebremse greift auch, wenn Fehlversuche von wechselnden IPv6-Adressen kommen (7732943a)
- **konsole**: Das Terminal öffnet sich auch, wenn LCM über IPv4 und IPv6 zugleich erreichbar ist (674353e5)
- **mcp**: Die MCP-Schnittstelle startet auch, wenn LCM an eine IPv6-Adresse gebunden ist (9b7e5d40)
- **netzbereiche**: LCM weist darauf hin, wenn in den erlaubten Netzen IPv4 oder IPv6 ganz fehlt (3de0cd65)
- **synology**: Synology-Geräte lassen sich auch über eine IPv6-Adresse anbinden (58450396)

### 🔧 Sonstiges

- **release**: Hinweise zu 2.5.7 ergänzt (50f4634f)
- **server**: Der Abbau-Test wartet auf den Abgleich im Hintergrund (6a91caf4)

## v2.5.6 - 2026-12-31

### 🐛 Bugfixes

- **agent**: nach einem Update ersetzt die neue Version den Rückfall erst, wenn ihre Verbindung zu LCM eine Minute am Stück gehalten hat (242ecfe1)
- **alarme**: ein Schadpaket wird sofort gemeldet, auch wenn kurz vorher schon ein gewöhnlicher Frühwarn-Alarm kam (d93979fe)
- **alarme**: eine gescheiterte Benachrichtigung wird nachgeholt, statt bis zum Ende der Sperrfrist verloren zu sein (96785638)
- **apt-cache**: Die Adresse eines APT-Caches erscheint bei Servern, im Audit-Log und in Job-Ausgaben ohne Benutzer und Passwort (27ba7e18)
- **apt-cache**: Ein APT-Cache, den eine Gruppen-Regel nutzt, lässt sich nicht mehr löschen, und eine Regel ohne gültigen Cache meldet einen Fehler statt Erfolg (8311ce75)
- **deep-scan**: scheitert ein Prüfschritt, entsteht kein „sauberer“ Bericht mehr; die früheren Befunde bleiben und der Job nennt den Schritt (f35a4ec1)
- **demo**: die öffentliche demo zeigt einen eingerichteten cve-scanner statt eines fehlenden (8d3462fe)
- **docker**: Beim Container-Update bleiben mit --mount eingebundene Ordner, tmpfs und Volume-Optionen erhalten (99dab60e)
- **docker**: Container mit --rm werden beim automatischen Update nicht mehr gelöscht, sondern mit Hinweis ausgelassen (cec1c866)
- **docker**: Ist Docker vorübergehend nicht lesbar, bleiben Bestand und CVE-Funde stehen; ein entfernter oder abgeschalteter Dienst räumt sie ab (e97fce94)
- **docker**: auch Portbereiche wie 8080-8081 zählen jetzt als an der Firewall vorbei erreichbar und werden bei den CVEs bewertet (7afdb84c)
- **firewall**: Wechselst du den SSH-Port des LCM-Hosts, bleiben Oberfläche und Agent-Port erreichbar (867d3911)
- **firewall**: eine geleerte IP-Allowlist sperrt dich nicht mehr vom Server aus (38e408f8)
- **frühwarnung**: die Online-Abfrage holt jetzt alle Seiten der Antwort, statt lange Trefferlisten abzuschneiden und offene Befunde als behoben zu melden (4e887e64)
- **neustart**: Ein Neustart gilt erst als gelungen, wenn der Server wirklich neu gestartet hat (b1530fed)
- **pakete**: Eingefrorene Versionen bleiben bei jedem Update eingefroren und halten andere Updates nicht auf (cdc56c3b)
- **probe**: ein Update des Mess-Werkzeugs löscht deine eigene Dienstdatei nicht mehr (2eb26620)
- **protokolle**: Job-Ausgaben, SSH-Protokoll und Audit-Log verdecken Passwörter und Schlüssel aus eigenen Befehlen, auch in JSON und Optionen wie --client-secret (d0ac4b67)
- **regeln**: Gruppen-Regeln für Sicherung und Bereinigung lassen sich nicht mehr anlegen, und vorhandene melden beim Lauf, dass sie nichts ausführen, statt Erfolg (7736050c)
- **sammel-update**: Die Live-Meldung zum Sammel-Update nennt keine Serverzahlen mehr, nur noch ob eines läuft (b852ccc5)
- **schlüssel**: bricht rotate-db-key ab, geht der neue Schlüssel nicht mehr verloren, er liegt dann als lcm.key.new im Datenverzeichnis (9e3f23f9)
- **server**: Agent-Server lassen sich mit Bereinigung entfernen, und LCM löscht dabei nur Konten, die es dort verteilt hat (e2505ff3)
- **server**: Verbindet ein Gruppenverwalter einen Server mit einer anderen Maschine neu, gibt ein Admin die System-Benutzer erneut frei; ein neues Agent-Token stellt dort nur noch ein Admin aus (dcaf5182)
- **server**: Ändert oder verbindet ein Gruppenverwalter einen Server, verrät LCM keine fremden Adressen und überschreibt keine zwischenzeitlichen Änderungen (17d9ebaa)
- **speicher**: Ein nicht aktiver RAID-Verbund gilt als Ausfall statt als gesund, und Container melden die Verbünde ihres Wirts nicht mehr (a0c9ce36)
- **ssh**: Scheitert ein Wechsel des SSH-Ports, stellt LCM SSH und Firewall zurück und meldet, was offen geblieben ist (7d19edeb)
- **subscription**: ein gescheitertes erneutes Einrichten lässt deinen Enterprise-Zugang bestehen (960f28e1)
- **zeitpläne**: Nach einem Datenbankfehler beim Neuladen bleiben die Zeitpläne aktiv, und LCM holt das Neuladen nach (7648d7de)

### 🔧 Sonstiges

- **deps**: ws auf 8.23.4 anheben, behebt zwei gemeldete Lücken im Testwerkzeug (e917e895)
- **release**: Hinweise zu 2.5.6, eingeschränkte Server mit eingefrorenen Versionen neu verbinden (d5089dae)
- **ui**: Zwei Browser-Tests warten auf den fertigen Zustand und stellen ihre Einstellungen zuverlässig zurück (51d9d01b)

## v2.5.5 - 2026-12-30

### 🚀 Features

- **bausteine**: Neue Rolle „Redis/Valkey verwalten“ zum Bearbeiten der redis.conf (509ce353)

### 🐛 Bugfixes

- **2fa**: Eine begonnene 2FA-Einrichtung muss innerhalb von 15 Minuten bestätigt werden (c4ef4b6f)
- **advisories**: Frühwarnung erneuert Schwere und behebende Version bekannter Meldungen (420c3205)
- **advisories**: Frühwarnung nennt nur behebende Versionen der eigenen Distributionsversion (6a585ec0)
- **advisories**: Frühwarnung wertet jede Versionsspanne einer Meldung aus (2a06f8fc)
- **agent**: Der Befehl zum Einrichten von Hand findet lcm-agent auch auf RHEL, Rocky und AlmaLinux (7fc44319)
- **agent**: Unter SELinux startet nach einem kaputten Update wieder die vorige Version des Agents (44437875)
- **anmeldung**: Auch beim Einschalten der Zwei-Faktor-Anmeldung ist die Zahl der Code-Versuche begrenzt (4bf79c79)
- **anmeldung**: Neue API-Schlüssel gibt es nur noch nach Bestätigung mit dem aktuellen Passwort (8b2bbfbe)
- **anmeldung**: Offene Konsolen, Live-Ansichten und der Ereigniskanal enden, sobald das Konto erst 2FA einrichten oder sein Passwort ändern muss (4a12c8b1)
- **apps**: Versionskommandos laufen nur noch als root, wenn allein root die Anwendung ändern kann (9835ddf2)
- **backup**: Wiederherstellung wird abgelehnt, wenn LCM_ENCRYPTION_KEY nicht zum Schlüssel der Sicherung passt (a8d68d64)
- **bausteine**: die Rollen „Prometheus verwalten“ und „BIND verwalten“ sind enger gefasst (62171b58)
- **bausteine**: „PostgreSQL verwalten“ ändert auf Debian, Ubuntu und SUSE die Serverkonfiguration nicht mehr (ce83ea79)
- **bausteine**: „Redis/Valkey betreiben“ ändert die Konfiguration nicht mehr (19188a6a)
- **benutzer**: Der volle Name kommt auch auf RHEL-Minimalsystemen an (f8e661d9)
- **benutzer**: Ein abgelehntes Entfernen lässt offene Aktivierungslinks gültig (9e1a38eb)
- **benutzer**: Konto und Home bleiben, wenn der Benutzer auch über eine Gruppe auf dem Server ist (1cd09ed7)
- **benutzer**: Sperren und Freigeben eines Kontos melden nur noch Erfolg, wenn sie auch wirken (86fc76fd)
- **crowdsec**: nach Änderung von Adresse oder Login das LAPI-Passwort neu verlangen (60d560ed)
- **cve**: Der Scan-Cache der Container-Scans wird wöchentlich geleert (357ddf0b)
- **docker**: Container läuft weiter, wenn das Update ihn nicht austauschen kann (12ff4dbe)
- **einstellungen**: Der Anmelde-Benutzer für neue Server darf keine Leer- und Shell-Zeichen enthalten (f463a521)
- **email**: nach Änderung von Server oder Zugang das SMTP-Passwort neu eingeben (d227689d)
- **firewall**: Auf Alpine und Arch sperrt ein Neustart keine Ports mehr, die in LCM freigegeben sind (58b43e90)
- **firewall**: Beim Entfernen fremder Freigaben kappt LCM den SSH-Zugang nicht (2fcea472)
- **firewall**: Eigene nftables-Sperrregeln zeigt LCM an, statt die Firewall als inaktiv zu melden (05e87dd1)
- **firewall**: Port-Weiterleitungen, Quell-Ports und Protokolle von firewalld entfernt LCM erst, wenn du es bestätigst (add1c2bc)
- **kernel**: Alte Kernel entfernen lässt verwandte Kernel-Varianten und ihre gemeinsamen Header stehen (ca4bc4c4)
- **kernel**: Pins „nicht entfernen“ gelten auch beim Entfernen alter Kernel, Vorschau und Job nennen den Grund (f1246dca)
- **konfiguration**: Anfangspasswort nach dem ersten Start aus config.json und Sicherungen entfernen (9dde43c8)
- **packages**: Auf Arch funktioniert pacman auch, nachdem die letzte Paketsperre aufgehoben wurde (43cc8852)
- **packages**: Updates werden auf RHEL-Systemen auch erkannt, wenn eine Paketquelle wie CrowdSec signierte Metadaten hat (c5ac4702)
- **pakete**: Auch die Ablehnung von apt 3 (Ubuntu 26.04) zählt nicht als Störung (cbc65b93)
- **pakete**: Aufräumen nicht benötigter Pakete bricht ab, wenn dabei geschützte Systempakete wegfielen (3599346f)
- **pakete**: Ein abgelehntes Aufräumen zeigt den Server wieder als gestört, damit es nicht unbemerkt bei jedem Lauf scheitert (c08d4732)
- **pakete**: Ein nicht mehr benötigtes busybox hält das Aufräumen nicht mehr auf (7cddb0b4)
- **pakete**: Gezieltes Entfernen und Aktualisieren trifft nur erfasste Pakete und beachtet eingefrorene Versionen (3d38b891)
- **pakete**: Lehnt LCM das Entfernen geschützter Pakete ab, gilt die Paketverwaltung des Servers nicht mehr als gestört (f6270392)
- **pakete**: Lehnt apt das Entfernen selbst ab, gilt der Server nicht mehr als handlungsunfähig (c6604029)
- **pakete**: Lehnt dnf das Entfernen selbst ab, nennt LCM den Grund statt einer unlesbaren Ausgabe (be214e68)
- **pakete**: Pakete entfernen bricht ab, wenn dabei geschützte oder angepinnte Pakete mit wegfielen (7076d58d)
- **pakete**: Pins „nicht entfernen“ halten auch, wenn Aufräumen oder Kernel-Entfernen sie über Abhängigkeiten mitnähmen (9612f88c)
- **pakete**: „Erneut versuchen“ startet nach gescheitertem Entfernen von Paketen kein allgemeines Aufräumen mehr (26cb0da9)
- **pins**: Paket-Pins greifen auch bei Paketnamen mit Großbuchstaben, die Schreibung bleibt erhalten (b0e1f5df)
- **schluessel**: Master-Key-Rotation nur bei gestopptem Dienst und nicht mit Schlüssel aus der Umgebung (c53050d4)
- **security**: Die CrowdSec-LAPI-Einrichtung übernimmt das neue Passwort auch bei stehendem Dienst (cbd6fe35)
- **security**: Entsperren und Allowlist melden bei fail2ban und CrowdSec das wirkliche Ergebnis (e5190682)
- **security**: LCM übernimmt das neue CrowdSec-LAPI-Passwort auch, wenn die Einrichtung später scheitert (5efbd3d5)
- **security**: Nach Starten, Stoppen und Entfernen zeigt LCM sofort den gemessenen Zustand von fail2ban und CrowdSec (69525828)
- **security**: SSH-2FA nennt den Grund, wenn die Paketverwaltung des Servers sie nicht unterstützt (0aa4a409)
- **security**: Startet fail2ban auf Alpine nicht, nennt der Job den Grund (ace1280f)
- **security**: Verzeichnisse abschotten lehnt LCM im eingeschränkten Modus ab, statt fälschlich Erfolg zu melden (8df4ec7f)
- **security**: fail2ban startet auch auf Servern ohne systemd (Alpine) (3189d007)
- **security**: fail2ban und CrowdSec melden einen Fehler, wenn der Dienst nicht läuft (68742e67)
- **security-tools**: gescheitertes Entfernen von fail2ban und CrowdSec wird gemeldet (393fd4e6)
- **server**: Bricht die Verbindung beim Auslesen ab, behält LCM den letzten Bestand und meldet den Fehler (79df386e)
- **server**: Frisch eingeschränkte Server gelten nicht mehr als „Helper veraltet“ (82d320f2)
- **server**: Linux-Benutzer der System-Gruppe kommen auf Server, die kein Admin angebunden hat, erst nach seiner Freigabe (70f02cef)
- **server**: Scheitert „Neu verbinden“, bleibt der bisherige Zugang zum Server erhalten (5207c1e7)
- **server**: Server aus mehreren Gruppen entfernt nur, wer alle diese Gruppen verwaltet (5e86f01c)
- **sicherungen**: gespeicherte Backup-Passphrase lässt sich wieder entfernen (073dcaf9)
- **sicherungen**: vorhandene Sicherungen bleiben nach einem Wechsel des Verzeichnisses ladbar und löschbar (4d10455c)
- **ssh**: Im eingeschränkten Modus erkennt LCM wieder, dass ein Server gehärtet ist (46a56770)
- **ssh**: Root-Login-Sperre und SSH-Härtung gelten nur noch als wirksam, wenn kein Match-Block sie aufhebt (2f506f18)
- **start**: Kein Fehlalarm zu den Rechten beim allerersten Start (cc0baf2e)
- **start**: LCM startet nicht mehr mit einem Schlüssel, der nicht zur Datenbank passt (d5788ff8)
- **ui**: Das Firewall-Fenster zeigt bei eigenen Regeln nur einen Status (52a79d73)
- **ui**: Der Einrichtungsassistent erkennt ein schon eingetragenes eigenes Zertifikat und lässt dich damit weiter (a19b8cba)
- **ui**: Fehlt beim Backup die Passphrase, ist das Feld rot markiert (42e3b802)

### 🔧 Sonstiges

- **bausteine**: vor dem Vergleich den Abgleich im Hintergrund abwarten (2931966b)
- **firewall**: firewalld-Test vom ufw des Testrechners unabhängig machen (2e87d8c0)
- **helper**: Skripte mit dem ganzen Helper als Datei ausführen, Linux begrenzt ein Argument auf 128 KiB (e3a165fa)
- **pakete**: Kommentar umbrechen (383f3851)
- **release**: Hinweise zu 2.5.5, Firewall auf Alpine und Arch vor dem nächsten Neustart neu anwenden (b1ed10ca)
- **security**: Entsperren und Allowlist prüfen das Ergebnis (b87d2566)
- **ui**: Der Test zum Hinweis über neue Zertifikatsnamen verträgt eine unveränderte Antwort (749ce8eb)

## v2.5.4 - 2026-12-29

### 🐛 Bugfixes

- **2fa**: Einrichten verlangt das Passwort, Einschalten beendet andere Sitzungen (f7c7c8dc)
- **2fa**: nach einem angenommenen TOTP-Code nur noch neuere annehmen (d0862978)
- **abgleich**: Entzug und Profiländerungen erreichen die Server (6030c31e)
- **acme**: gespeicherte DNS-Geheimnisse an die Anbieter-Adresse binden (b92140d9)
- **advisories**: Antworten und Dumps der Feeds begrenzen (cd809b52)
- **advisories**: Frühwarnung für AlmaLinux, Red Hat und openSUSE Leap berichtigen (3520a86f)
- **advisories**: Online-Frühwarnung findet Meldungen für Rocky Linux (316b6f3b)
- **advisories**: behebende Version der eigenen Distributionsversion nennen (25073129)
- **advisories**: lokale Kopie der Frühwarnung findet Meldungen für Ubuntu LTS (3e21d18c)
- **agent**: Netzliste auch bei der Anmeldung prüfen (4fd142fc)
- **agent**: enroll liest das Token von stdin oder aus einer Datei (f63eac6e)
- **agent**: neu anmelden ohne TLS nur mit --allow-http (0acd6b80)
- **agent**: verlorene Kommandos nach dem Wiederverbinden sofort scheitern lassen (53c97109)
- **aktivierung**: für gesperrte Konten und Systemkonten keinen Link mehr ausstellen (718924bf)
- **anmeldung**: 2FA-Anmeldung direkt nach einem Passwortwechsel nicht mehr abweisen (cf2319f3)
- **anmeldung**: Anmeldung nimmt nur JSON an (4d07e014)
- **anmeldung**: gleichzeitige Passwortprüfungen bei der Anmeldung begrenzen (bf72df5d)
- **anwendungen**: Update ohne die eingetragene Sicherung abbrechen (a5981c16)
- **anwendungen**: Versionskommandos unter dem Konto ausführen, dem die Dateien gehören (a5639f49)
- **api**: Ampel-Cache nur nach angemeldeten Änderungen leeren (cb3da6c1)
- **api**: X-Forwarded-Proto wie X-Forwarded-For vom Ende lesen (3d21027f)
- **api**: fremde SSH-Sitzung antwortet wie eine unbekannte (59ce24ee)
- **api**: gepackte Rümpfe ablehnen, großes Limit nur für das Upload-Formular (b8f4fd93)
- **api-schluessel**: Anlegen und Widerrufen nur mit Browser-Sitzung (1925a71e)
- **audit**: Zuweisen und Entziehen nennen den Linux-Benutzer (f47a8dd8)
- **auth**: Aktivierungs- und Reset-Links gelten nur für den Stand, für den sie ausgestellt wurden (99702867)
- **auth**: Sitzung bei einem Datenbankfehler nicht verwerfen (0c3b1076)
- **autorelease**: nur eigene MRs berücksichtigen (95d0dc1d)
- **backup**: gespeicherte Passphrase nur in Archive legen, die mit ihr verschlüsselt sind (b353bbfe)
- **bausteine**: Reichweite des Web-Verzeichnisses benennen (12f40a78)
- **bausteine**: mitgelieferte Rollen auf das Beschriebene begrenzen (334233ef)
- **benachrichtigungen**: Passwort bzw. URL nach Typ- oder Serverwechsel neu verlangen (f461746d)
- **benachrichtigungen**: Servertexte in Teams-Karten wörtlich anzeigen (270c0ae0)
- **benachrichtigungen**: Webhook-URL aus Fehlertexten heraushalten (043798c7)
- **benutzer**: Meldung für ein nicht erfasstes Konto übersetzen (862d862b)
- **benutzer**: Rollen beim Anlegen nur mit roles:write vergeben (44798a15)
- **benutzer**: Suchindex der E-Mail-Adresse bei jeder Änderung mitführen (eb31c5b8)
- **benutzer**: Zugänge vollständig entziehen, Fehler melden und wiederholen (9aac5898)
- **benutzer**: den letzten aktiven Administrator auch beim Löschen und bei gleichzeitigen Änderungen schützen (09c6e73b)
- **benutzer**: ohne roles:write beim Anlegen keine Rolle vorgeben (e9e857d4)
- **cli**: unbekannte Kommandos starten den Server nicht mehr, Systemverzeichnisse sind kein Datenverzeichnis (dcad6b68)
- **config**: unlesbares shared_tls_listen nur auf Loopback binden (df38a72c)
- **control**: Befehle an die Steuerbuchse nur mit Token aus dem Datenverzeichnis (57ba5043)
- **crowdsec**: Konfiguration auch mit dem CrowdSec der Distribution prüfen (a6d0c0f1)
- **crowdsec**: LAPI-Passwort weder als Argument noch ins SSH-Protokoll (0443a627)
- **crowdsec**: Ubuntu 26.04 und Debian 13 bekommen das Paket des Herstellers (14204fac)
- **crowdsec**: zentrale Zugangsdaten an das Recht an den Einstellungen binden (557016cd)
- **cve**: Ausgabe des Datenbank-Downloads begrenzen (65714abb)
- **cve**: Ausgabe des lokalen Trivy-Laufs begrenzen (bc93c991)
- **cve**: Lücken auf Debian und Ubuntu unter dem Quellpaket suchen (02b5d812)
- **cve**: Quittierung eines Frühwarn-Befunds verfällt bei neuer Lage (70d5c83d)
- **cve**: RPM-Bestand mit Epoche lesen (ecf2f787)
- **cve**: Rocky und AlmaLinux im CVE-Scan nicht mehr ohne Funde (d466d82e)
- **cve**: Spiegel-Läufe nacheinander ausführen (e2865e18)
- **cve**: Stand der Datenbank nicht durch einen Link im Cache schreiben (c76c86e5)
- **cve**: rpm-Versionen nach Epoche, Version und Release vergleichen (654a7275)
- **demo**: Demo-Konto ohne festes Passwort (90cf989d)
- **demo**: öffentliche Demo sperrt alles, was LCM selbst betrifft (be3bf7f0)
- **deps**: gorilla/websocket auf den Stand mit sicherem Maskenschlüssel heben (c929ec18)
- **docker**: Registry- und Token-Ziele nach einer Netzregel prüfen (c186ddc1)
- **docker**: Umgebung eines Containers nicht in Befehlszeile und Protokoll führen (36b63bb9)
- **dsm**: Zertifikatsabfrage befristen, Weiterleitungen nur auf demselben Gerät (5b6baef2)
- **einschraenkung**: Dateien im Home des Dienstkontos nur als dieses schreiben (d0a03afc)
- **einstellungen**: Sicherungseinstellungen unter derselben Sperre speichern (8bf017e8)
- **firewall**: Allowlist-Löschsperre auch für SSH-Freigabe und Regeln ohne Zeitplan (ac2de9c0)
- **firewall**: SSH-Portwechsel ohne auflösbare Allowlists lässt die Regeln stehen (bd5bfa46)
- **firewall**: eigene Ports am LCM-Host offen halten und nftables auslesen (0fbd9d28)
- **firewall**: eigene Ports im Fenster mit ihrer Aufgabe benennen (9891c7c0)
- **geheimnisse**: LAPI-Passwort, Console-Key und Enterprise-Schlüssel über stdin übergeben (ed839348)
- **geheimnisse**: Zugangsdaten aus Cache- und LAPI-Adressen nicht an Lesende ausgeben (f5d664a5)
- **geheimnisse**: gespeicherte Geheimnisse beim Update schwärzen (6ee81894)
- **geheimnisse**: gängige Passwort-Schreibweisen im Protokoll und in der Vorschau schwärzen (a2b0f114)
- **githubsync**: fremden Issue-Text als Codeblock übernehmen (5ac3d01c)
- **health**: Prüfungen kurz hintereinander zusammenfassen (50d3def1)
- **konsole**: Grund anzeigen, wenn der Server die Konsole beendet (517b9961)
- **konsole**: Web-Konsole nur, solange Anmeldung und Recht gelten (1c8d0bee)
- **konto**: Reset-Mails je Konto begrenzen (7590f03a)
- **konto**: erneute Passworteingabe mit Fehlversuchs-Sperre (7c98f736)
- **linux-benutzer**: Aktivierungslink gilt auch bei gleichzeitigem Einlösen nur einmal (08bf98f6)
- **linux-benutzer**: Aktivierungslinks verfallen bei Neuausstellung, Sperre, E-Mail-Wechsel und Entzug (c14fb902)
- **linux-benutzer**: SSH-Schlüssel nur als einzelne Zeile annehmen (d041408d)
- **linux-benutzer**: früher gespeicherte mehrzeilige SSH-Schlüssel nicht mehr verteilen (a9457f07)
- **logs**: den Logstrom beenden, sobald die Anmeldung nicht mehr reicht (2b3d6379)
- **mcp**: Anfragegröße, Verbindungen und Rate je Schlüssel begrenzen (305e0792)
- **mcp**: Rechte und Sichtbereich des Key-Besitzers gelten je Anfrage (eafe29b7)
- **netz**: Versionsquellen und Image-Scans nach der Netzregel prüfen (7a9001b3)
- **netz**: am gemeinsamen Port Handshakes je Quelle begrenzen (f7d98b58)
- **onboarding**: Fingerprint verlangen, verwaltete Rechner am Schlüssel erkennen (a2a31d0a)
- **packaging**: Enterprise-Pakete erscheinen wieder im Enterprise-Kanal (ef070325)
- **packaging**: postinstall folgt keinen Links, Selbstverwaltung nur bei Erstinstallation (6f25495a)
- **portscan**: vom Server gemeldete Adressen einschränken (379f42ce)
- **probe**: API-Schlüssel nur an das eigene Zertifikat senden (cf47fa13)
- **probe**: Hostnamen im HTML-Bericht maskieren (b697829f)
- **profile**: Konfiguration von LCM und Netzwerk-Skripte für eigene Regeln gesperrt (fd0fd9b6)
- **profile**: Prüfung eigener sudo-Regeln schärfen (b0e56532)
- **profile**: mitgelieferte Regelbausteine führen nicht mehr zu root (73d0b5eb)
- **provisioning**: Arbeit in ~/.ssh nur noch mit den Rechten des Benutzers (2fbfec31)
- **provisioning**: Passwörter zentraler Linux-Benutzer nur noch über stdin setzen (8f495cfb)
- **rbac**: Gruppenverwalter weisen nur freigegebene Linux-Benutzer zu (8d85d704)
- **rechte**: Härtung und Rechtekorrektur treffen nur das geprüfte Verzeichnis (941719c4)
- **regeln**: Aufräum-Regel beachtet die Paket-Pins (cab5de85)
- **regeln**: Verweis auf eigene Aktionen als Zahl lesen (f41d9f2c)
- **remote**: Inventar je Verbindung begrenzen (113e37bb)
- **remote**: Testament eines Agents nur auf dem eigenen Status-Topic annehmen (916fb245)
- **remote**: Zählertabelle der Agent-Verbindungen begrenzen (cbdf3ed6)
- **restore**: Programme und Pfade des Hosts aus der laufenden Konfiguration behalten (0d79216f)
- **sandbox**: Umgebung nicht in die Aufrufzeile von bubblewrap schreiben (a785a141)
- **sandbox**: bubblewrap auch unter dem gehärteten Dienst nutzen (83007e6a)
- **scan**: Server in anderen Sprachen richtig auslesen (65711455)
- **security**: Rechte-Wächter fasst keine Systemverzeichnisse und fremden Ordner mehr an (f2a464c2)
- **server**: Adressen des LCM-Hosts nur noch für Administratoren (acef78aa)
- **server**: Agent-Server gelten nie als LCM-Host (fc17d7dd)
- **server**: Einrichtungsschlüssel nur noch für Administratoren (06cddeb7)
- **server**: neuen Dienstschlüssel speichern, bevor der alte entzogen wird (213e796c)
- **sicherung**: vorgemerkte Wiederherstellung sperren, befristen und verwerfbar machen (3ff73cfa)
- **sichtbereich**: Betreuer sehen nur eigene Gruppennamen und keine fremden Anmeldedaten (f62acb0f)
- **ssh**: SFTP-Beschränkung und Root-Sperre greifen (f4e046df)
- **ssh**: gesammelte Kommandoausgabe begrenzen (1bce44f6)
- **storage**: Feldwerte, die wie gepackte beginnen, lesbar halten (f76e4001)
- **subscription**: beim Entfernen und Widerruf zurück zum Community-Kanal (5cbaa2a3)
- **support-ende**: sehr alte Releases als abgelaufen werten (01088bfe)
- **terminal**: Größe einer Nachricht des Browsers begrenzen (821a78d5)
- **trivyd**: Lesefristen für den HTTP-Dienst (216199d1)
- **ui**: Token nicht mehr in den Enroll-Befehl schreiben (3d77c7c1)
- **wartung**: Docker-Check lässt Server in Wartung aus (26e504d7)
- **zeitplaene**: Bereinigung auch ohne Log-Frist ausführen (81eeae34)
- **zeitplaene**: Health-Ping mit anstehender Arbeit nicht auslassen (75f39fbd)
- **zeitplaene**: Takt begrenzen und unlesbare Ausdrücke sichtbar machen (b3a8ed67)
- **zeitplaene**: vor der Ausführung den heutigen Stand prüfen (826c695b)
- Abhängigkeiten aktualisiert

### ⚡ Performance

- **advisories**: Beschreibungen der Frühwarnung gleichzeitig holen (2c59b15c)
- **fahrkarten**: abgelaufene Fahrkarten höchstens einmal je Sekunde aufräumen (5870f36a)

### 🔧 Sonstiges

- **agent**: Token abfragen lassen, Anmeldung ohne TLS nur ausdrücklich (736d4f23)
- **api**: Rechte-Matrix über alle Routen (1048e527)
- **backups**: Hinweise zur Wiederherstellung an die richtige Stelle setzen (4a2bf6be)
- **benutzer**: Kommentar an die richtige Funktion setzen (19dc13f7)
- **benutzer**: Sperren, Entfernen, Profile und Verzeichnisrechte (9f17839c)
- **cve**: Rocky und AlmaLinux als vom CVE-Scan abgedeckt führen (2fa0e68c)
- **e2e**: 2FA einrichten mit Passworteingabe (6e4d1041)
- **e2e**: Stand der Schwachstellen-Datenbank nur an sichtbaren Treffern prüfen (af4c84e1)
- **konsole**: beschreiben, wann eine offene Konsole endet (25d43468)
- **packaging**: abgeschafftes setup-enterprise.sh entfernen (d11b5e29)
- **release**: Abhängigkeits-Updates stehen im Changelog in einer Zeile (4f952db7)
- **release**: Hinweise zu 2.5.4 (f84bddfb)
- **release**: Renovate-MRs nach enterprise zulassen (21b0601c)
- **renovate**: wöchentliche Updates für develop, community und enterprise (a77faeb2)
- **sandbox**: Grenzen der Netzsperre unter Landlock nennen (ff959a89)
- **sandbox**: Mindestversion von bubblewrap streichen (64633363)
- **security**: Gültigkeit von Aktivierungs- und Reset-Links beschrieben (567ef80c)
- Entwicklungswerkzeuge aktualisiert

## v2.5.2 - 2026-12-15

### 🐛 Bugfixes

- Abhängigkeiten aktualisiert

### 🔧 Sonstiges

- Entwicklungswerkzeuge aktualisiert

## v2.5.1 - 2026-12-11

### 🐛 Bugfixes

- **update**: LCM startet nach dem Update auch mit großer Datenbank, statt beim Schwärzen der Historie abgebrochen zu werden (cda1fcf0)
- Abhängigkeiten mit Sicherheitskorrekturen aktualisiert

### 🔧 Sonstiges

- Entwicklungswerkzeuge aktualisiert

## v2.5.0 - 2026-12-10

### 🚀 Features

- **apps**: AdGuard Home aus LCM aktualisieren, mit Sicherung vorab (c7852a87)

### 🐛 Bugfixes

- **apps**: AdGuard-Sicherung ist nur für root lesbar und enthält keine Anmeldesitzungen (876ddd04)
- **apps**: Nach einem Update aus LCM steht sofort die neue Version am Server (7ffe01c4)
- **profile**: „AdGuard Home verwalten“ gibt kein Schreibrecht mehr auf das Programm (871750e3)
- **provisioning**: Passwörter neuer Benutzer landen nicht mehr in der Befehlshistorie (fb9d84d4)

### 🔧 Sonstiges

- **apps**: Tests rechnen mit den mitgelieferten AdGuard-Aktionen (1924dd40)
- **release**: Hinweise zur Reihe 2.5 (773a52b8)

## v2.4.3 - 2026-12-09

### 🐛 Bugfixes

- **agent**: Nach lcm-agent enroll verbindet sich ein schon laufender Agent sofort mit dem neuen Token (413eae42)
- Abhängigkeiten aktualisiert

### 🔧 Sonstiges

- **deps**: ws 8.23.1 in der Testumgebung (GHSA-37g9-w4hg-h9qr) (cbc0ea94)
- Entwicklungswerkzeuge aktualisiert

## v2.4.2 - 2026-12-01

### 🐛 Bugfixes

- **cli**: unbekannte Kommandos starten den Server nicht mehr, Systemverzeichnisse sind kein Datenverzeichnis (dcad6b68)
- **deps**: gorilla/websocket auf den Stand mit sicherem Maskenschlüssel heben (c929ec18)
- **packaging**: Enterprise-Pakete erscheinen wieder im Enterprise-Kanal (ef070325)
- **security**: Rechte-Wächter fasst keine Systemverzeichnisse und fremden Ordner mehr an (f2a464c2)

### 🔧 Sonstiges

- **e2e**: Stand der Schwachstellen-Datenbank nur an sichtbaren Treffern prüfen (af4c84e1)
- **release**: Abhängigkeits-Updates stehen im Changelog in einer Zeile (4f952db7)
- **release**: Renovate-MRs nach enterprise zulassen (21b0601c)
- **renovate**: wöchentliche Updates für develop, community und enterprise (a77faeb2)

## v2.4.1 - 2026-11-30

### 🐛 Bugfixes

- **agent**: Bereits angelegter, nie verbundener Agent-Server führt mit neuem Token weiter zur Anleitung (8635b940)
- **ui**: Neues Agent-Token zeigt den Anmeldebefehl mit der echten LCM-Adresse statt eines Platzhalters (c6bc9cde)

### 🔧 Sonstiges

- **agent**: Testzertifikate gelten auch an Tagen, an denen die Monatsrechnung in die Zukunft springt (4e7f2b6f)

## v2.4.0 - 2026-11-26

### 🚀 Features

- **agent**: Agent-Bugfixes kommen auch auf Server, deren LCM sie selbst noch nicht hat (f0da2ba1)
- **agent**: Agent-Update auch auf Servern mit dnf, zypper, apk und pacman (48021a7c)
- **agent**: Agent-Updates gezielt per Knopf oder Gruppenregel, nie über die LCM-Version hinaus (8d049c6d)
- **agent**: LCM erkennt, was ein Agent kann, und empfiehlt bei veralteten Agenten ein Update (972253b5)
- **agent**: lcm-agent status zeigt Verbindung, Jobs und Update-Stand, und das Journal nennt Trennungen mit Grund (c59fe870)
- **onboarding**: Server lassen sich auch aufnehmen, wenn su gesperrt ist und root dasselbe Passwort hat wie der Anmelde-Benutzer (0d34c1d9)
- **remote**: LCM zählt die Verbindungsabbrüche eines Agents und färbt den Server gelb, wenn sie sich häufen (68e657ab)
- **ui**: Agent-Einrichtung im Onboarding für jedes unterstützte System (f67ebcf8)

### 🐛 Bugfixes

- **agent**: Agent verbindet sich nach jedem Abbruch selbst neu und hängt nicht mehr fest (ce2c2f0d)
- **agent**: Beim Entfernen des Agents verschwinden auch die Sperren von dnf, zypper und pacman, und die dnf-Sperre sitzt nur im Abschnitt techeve-lcm (b01f93f5)
- **agent**: Das Agent-Update auf Arch zieht keine Paketlisten mehr, zypper behält sein Schloss, und fremde Versionen laufen nie als Skript (072de0cc)
- **agent**: Das Agent-Update läuft auf Arch auch in Containern ohne Landlock (36bd6fb2)
- **agent**: Das Zertifikat aus dem Einrichtungstoken gilt nicht mehr ewig (ba9cd04f)
- **agent**: Ein Abbruch gleich nach dem Start beendet das Kommando (9e0570e2)
- **agent**: Ein Job, den ein LCM-Neustart unterbrochen hat, bekommt das Ergebnis des Agents nachgetragen (7cb6dc7c)
- **agent**: Ergebnis nach geordnetem LCM-Neustart weiter im Job nachtragen (9eab9749)
- **agent**: Job-Ablage und Ergebnisgröße robuster (74916f90)
- **agent**: Kommandos laufen nach einem Agent-Neustart nicht doppelt und Abbrüche treffen nur das eigene Kommando (dfee10f6)
- **agent**: Konfiguration des Agents wird atomar geschrieben, zu offene Rechte stehen im Journal (bfc5d28f)
- **agent**: LCM erkennt die Version echter Agenten wieder (80734c68)
- **agent**: Laufende Kommandos überstehen Verbindungsabbrüche und Neustarts des Agenten (2a574a91)
- **agent**: Nach einem gescheiterten Agent-Update stimmen Paket und Befund (27fc7422)
- **agent**: Server-Adresse ohne Hostnamen wird bei der Einrichtung abgewiesen (6aacc500)
- **agent**: Viele Agenten hinter einer Adresse sperren sich nach einem Neustart von LCM nicht mehr aus (fc790588)
- **agent**: alte Agenten haben wieder eine Notbremse, Abweisung durch LCM rollt kein Update zurück (c3cfdcf6)
- **agent**: gescheiterter Verbindungsaufbau zählt nicht mehr als Trennung (8c8b28e2)
- **agent**: letzter Stand in status.json erst nach dem Takt-Schreiber (c9370fcd)
- **agent**: pacman-Rückfall greift auch, wenn seccomp die Landlock-Regeln verbietet (8cb82e4b)
- **benutzer-abgleich**: Änderung während eines laufenden Abgleichs geht nicht mehr verloren (94897df4)
- **ci**: Zugangsdaten mit Anführungszeichen oder Backslash brechen das Hochladen der Pakete nicht mehr (66b536cf)
- **docker**: Compose-Update läuft im eingeschränkten Modus (223d28dd)
- **haertung**: Vorschlagssuche für Welt-Rechte lief mit kaputtem Skript (f769dc78)
- **jobs**: LCM bricht Jobs auf Agent-Servern nicht mehr wegen Stille ab (2707b989)
- **mcp**: Der MCP-Dienst gibt seinen Port beim Stoppen zuverlässig frei, auch wenn er gerade erst gestartet war (8677d58d)
- **remote**: Konsole und Inventar begrenzen den Speicher (0c4c0013)
- **remote**: Unangemeldete Agent-Verbindungen binden keinen Speicher mehr (12c02599)
- **snaps**: verschobene Snap-Updates melden und Bestand neu einlesen (dfc6924c)
- **storage**: Demo-Daten und SBOM-Scan melden Schreibfehler (9238bc9f)
- **trivyd**: Fehler beim Schreiben der SBOM-Datei wird gemeldet (f5f64fad)
- **ui**: Agent auf Arch mit vollständigem Systemupdate installieren (pacman -Syu) (4f4b9895)
- Abhängigkeiten aktualisiert

### ♻️ Refactoring

- **tests**: errors.Is/errors.As statt direktem Vergleich, Setup-Fehler prüfen (60a776b2)
- Fehlervergleiche mit errors.Is und errors.As (73bf5209)
- Namen und Muster ohne Kollision mit eingebauten Namen (30a5fa9d)
- letzte Qodana-Punkte (doppelter Parameter, ungenutzte Hilfsfunktion, Journal-Schließfehler) (eed2f0a1)
- ungenutzten Code entfernen, eingebaute Namen nicht überdecken (14b6567d)

### 🔧 Sonstiges

- **agent**: Agent-Skripte gegen echte Paketverwaltungen im Container prüfen (b1ffa534)
- **agent**: Fehlerinjektion zwischen Agent und LCM belegt die Schwachstellen (35561475)
- **agent**: Fuzz-Tests für Wire, Hub, Konsole, Job-Ablage und Zertifikatsprüfung (6223520d)
- **agent**: Sicherheitsdurchsicht des Agenten (Paket G) (8ab414f3)
- **agent**: Wettläufe in zwei Job-Tests beseitigen (b14763db)
- **agent**: lokaler Agent-Build immer statisch wie in der CI (838b31f6)
- **docs**: Doku-Kopfzeile verlinkt GitLab und GitHub (79ff5a5f)
- **en**: Paketierung mit purge-Liste, Abhängigkeitstabelle wie im Deutschen (df0fa172)
- **packaging**: Paket-Skripte unter wählbarer Shell (LCM_TEST_SHELL) (8bd08a06)
- **plan**: A3 abgeschlossen, B18 gebaut und auf Debian 11 geprüft (222a2bb9)
- **plan**: A3 auf echten Debian-Systemen, Funde und B18 (19136295)
- **plan**: Analyse- und Umbauplan für einen robusten LCM-Agenten (1638587b)
- **plan**: Bestand alter Agent-Versionen im Repo geprüft (f9634229)
- **plan**: E-3, F, G, H ausgearbeitet, Entscheidungen vom 24.11. ergänzt (8cfb8890)
- **plan**: Entscheidungen zum Einmal-Token eingetragen (38d30ffc)
- **plan**: Paket I – Agent als rpm, apk und Arch-Paket aus repo.techeve.de (2a5e1730)
- **plan**: Support-Matrix der Distributionen und Testplan (70259b17)
- **plan**: Umsetzungsstand E-3, F-1, F-2 und F-3 (zu prüfen) (53617e34)
- **plan**: Wortlaut zu Entscheidung 7 und C-3 nachgezogen (8637b587)
- **release**: Abhängigkeits-Updates stehen im Changelog in einer Zeile (d7150007)
- **release**: Hinweise für die Reihe 2.4 (a2741bd4)
- **release**: Hinweise und Changelog von 2.4.0-beta.1 ohne bereits veröffentlichte Punkte (107bbd9e)
- **release**: Renovate-MRs nach community und enterprise zulassen (c25b291d)
- **release**: automatische Wochen-Releases beschreiben (b9c83282)
- **release**: wöchentliches Patch-Release und Aufwärtsmerge automatisieren (84822ad7)
- **remote**: echte ältere Agenten mit Ergebnis nach Reconnect und Konsole, aktueller Agent gegen älteren Server (33e3a055)
- **renovate**: wöchentliche Updates für develop, community und enterprise (4fae937a)
- **services**: Benutzer-Abgleich-Tests warten auf die Hintergrund-Abgleiche statt zu pollen (37126961)
- **tools**: distro-matrix.sh für die Agent-Pakete auf dem Testbett (b1051f53)
- **trivyd**: Download-Test ohne eigene Frist (325723f1)
- Abkürzung SSHE nur noch in der Tabelle der unterstützten Systeme (1b199083)
- Abschnitt Architekturen (x86-64 und ARM), Raspberry Pi OS 32 bit ohne Agent und Host (0eb4271f)
- Angaben zur config.json in bestehenden Seiten richtiggestellt (50f0560c)
- Beispiele als Konfigurationen je Servertyp (0ab12ad2)
- Debian 11 aus der Seite Unterstützte Systeme genommen (a56b6b21)
- Docker-Beispiel nennt, dass Container- und Compose-Regel den Voll-Modus brauchen (219f0247)
- Einstieg mit Agent und allen Paketverwaltungen (59fef323)
- Historisches aus Referenz und Installation entfernt (458a2fec)
- Historisches aus den Anleitungen entfernt (a0b7f29c)
- Host-Spalte bei Proxmox und UCS leer, Desktop-Tabelle ohne Host-Spalte (7c7055d0)
- LCM Remote mit Rückfall, Befunden der Status-Pille und lcm-agent status (b394aa9d)
- Matrix je Distribution auf der Seite Unterstützte Systeme (3767a661)
- Matrix mit Spalte SSHE, Desktop-Distributionen nach unten (6bec7d5d)
- Paketkanäle für alle Paketverwaltungen, ohne Server-Interna (3147b403)
- Qodana-Bericht (Rest) ausgewertet, offene Punkte festgehalten (241cca97)
- SSH-Anbindung in der Menügruppe Anbindung (38a7205f)
- SSH-Anbindung mit login-Probe und Entscheidungshilfe zum eingeschränkten Modus (b57cced8)
- SSH-Anbindung nach dem Docker-Fix, jwt_secret-Altlast im Sicherheitsmodell entfernt (e2d176f6)
- Seite CI/CD & Releases aus der öffentlichen Doku genommen (713b57a8)
- Seite „Unterstützte Systeme“ mit den getesteten Systemen für LCM und Agent (49aaa3ad)
- Seitenleiste mit Gruppen, Unterebenen und deutschen Beschriftungen (7db72524)
- Sicherheitsbericht und offene Punkte nach den Entscheidungen vom 24.11. (060d8523)
- Startseite mit Agent, Systemen und Schnelleinstieg zur Support-Seite (f3385f82)
- Startseite zeigt das Icon der Karte Sicherheit (padlock statt fehlendem shield) (ae5f4eb4)
- Support-Matrix mit den Testergebnissen vom 26.11. für SSH, eingeschränkten Modus und CVE (7600ac6b)
- Versionshinweise ab LCM 2.4 und ab Agent 2.4 (b15c78d7)
- compat:agents, packaging:shells, packaging:units und Prüfung auf CGO_ENABLED=0 in binaries (4647b651)
- neue Seite Konfigurationsdatei config.json (4b44de2b)
- neue Seite SSH-Anbindung (f4a892fa)
- offene Entscheidungen nach Qodana und Sicherheitsdurchsicht (6afa57e9)
- offene Qodana-Befunde in internal/core und cmd (aabe6e19)

## v2.3.2 - 2026-11-25

### 🐛 Bugfixes

- **agent**: Der Agent bleibt unter dnf, zypper, apk und pacman bei Systemupdates stehen (4a5bece3)
- **ci**: Agent-Pakete für rpm, apk und Arch kommen mit jedem Release in repo.techeve.de (5aa55d14)

### 🔧 Sonstiges

- **packaging**: Die Paket-Skripte des Agents laufen in der CI unter dash, busybox sh und bash (291d603d)

## v2.3.1 - 2026-11-25

### 🐛 Bugfixes

- **cli**: unbekannte Kommandos starten den Server nicht mehr, Systemverzeichnisse sind kein Datenverzeichnis (66645ddd)
- **deps**: gorilla/websocket auf den Stand mit sicherem Maskenschlüssel heben (0fdccc9a)
- **security**: Rechte-Wächter fasst keine Systemverzeichnisse und fremden Ordner mehr an (52759007)

### 🔧 Sonstiges

- community nimmt hotfix/*-Branches an, wenn enterprise eine ältere Reihe führt (e2629061)

## v2.3.0 - 2026-11-22

### 🚀 Features

- Agenten vertrauen eigenen Zertifikaten einer privaten CA (a0211ac4)
- Block „Öffentliche Adressen“ mit Adressmodus, Ports, Zugriff und Hilfe; Ports und gemeinsamer Port lassen sich zur Laufzeit umschalten (41308ee4, abba547d, 4973452a)
- Eigene Zertifikate aus der config.json werden nach Namen ausgeliefert (ecc71f04)
- Einführung auf der Seite des LCM-Hosts in acht Stationen, als Fenster am Rand (6f5b072e, 26e06ca6, 90280918)
- Einrichtungsassistent mit zehn Schritten: Anmeldung im Browser, Adressen, Schnittstellen, Zugriff, Zertifikat, neue Server, E-Mail-Versand, Aufbewahrung, Backup sowie Subscription und Paketkanal, mit Zurück und Hilfe-Spalte (e53f52f7, fa4f9f6a, 318e5469)
- Erlaubte Netzbereiche lassen sich je Dienst festlegen (b24da471)
- Firewall des LCM-Hosts beschriftet die eigenen Ports nach Schnittstelle und weist bei HTTP-01 auf Port 80 hin (6f2198a1)
- Kanalwahl im Assistenten gilt mit „Weiter“, nach dem Aktivieren eines Keys empfiehlt er den Enterprise-Kanal (14a797af)
- Karte „Onboarding“ mit Anleitung für Debian, Ubuntu, RHEL und andere Systeme; Seite MCP verschlankt (1c290ef7)
- LCM bedient Oberfläche, Agent und MCP auf Wunsch über einen gemeinsamen Port (646b06d9)
- LCM holt und erneuert Zertifikate per Let's Encrypt (HTTP-01) (2f479fc8)
- Let's Encrypt holt die Namen aus den Adressen, öffnet Port 80 nur während der Prüfung und bietet die Zertifikatskette zum Download (90dd01b8, 9ed48305, a6b1b1d9)
- Let's Encrypt in den Einstellungen einrichten, auch per DNS-01 (2fbb3a9d, 7e50e89b)
- MCP spricht TLS (713e8d49, d630e4c7)
- Oberfläche und config.json führen dieselben Werte, Änderungen von Hand übernimmt LCM beim Start (579c3776)
- Schalter für Agent und MCP; ohne Namen ist eine Schnittstelle im gemeinsamen Port aus (5d22ba53, 3b67b662)
- Subscription-Keys gehen immer an repo.techeve.de, eine eigene Dienst-Adresse gibt es nicht mehr (db545831, 8d54baba)
- Token und Download-Befehl folgen dem ausgelieferten Zertifikat (66a4f96f)
- Trivy wird immer zusammen mit der Sandbox installiert (1538f15e)
- Warnung beim Enroll-Befehl, wenn die Agent-Adresse ohne Port ins Leere zeigt (10aa4490)
- Zertifikat direkt im Assistenten bei Let's Encrypt anfordern; ohne Namen ist der Reverse-Proxy vorgewählt und LCM bleibt auf der IP-Adresse (318e5469, 14a797af)
- Zertifikate lassen sich mit „lcm tls reload“ ohne Neustart neu laden (0af9c132)
- Zertifikate lassen sich per API hochladen, entfernen und neu laden (bbf05bd6)
- Zertifikate per DNS-01 bei gängigen DNS-Anbietern, RFC2136 und eigenem Skript (c88d6532)
- Zertifikate und Netzbereiche je Dienst in den Einstellungen verwalten (5d9d5a3e)

### 🐛 Bugfixes

- Bisherige Namen bleiben bei Let's Encrypt im Einsatz, bis der Umstieg bestätigt ist (c59f89e7)
- Der Adress-Schritt wartet auf Passwort und Zwei-Faktor-Anmeldung und leitet nicht mehr im Kreis um (c9a9e163)
- Der Hinweis zur Port-Berechtigung braucht kein Drop-in mehr (348dafca)
- Der Zwei-Faktor-Code geht erst mit Knopf oder Enter ab, nicht schon nach der sechsten Ziffer (27c9ac7a)
- Der Zähler der Einführung zählt alle Schritte durchgehend (86a13171)
- Die Datenbank von Trivy geht in der Sandbox nicht mehr verloren (dce50860)
- Die Prüfung von Let's Encrypt auf Port 80 ist gegen langsame und viele Anfragen geschützt (df945c1a)
- Ein Absturz im Let's-Encrypt-Lauf beendet LCM nicht mehr (4ef12100)
- Ein Zertifikat mit mehr Namen als nötig gilt als passend, Schalter lösen keine neue Ausstellung mehr aus (1288eeb6)
- Firewall des LCM-Hosts nennt alle eigenen Ports von LCM (c9450634)
- Firewall im eingeschränkten Modus: LCM hält ufw nicht mehr für installiert, wenn es fehlt (63e1c068)
- Gemeinsamer Port begrenzt gleichzeitige TLS-Handshakes (01f2a007)
- Gestartete Aufträge, auch das Anwenden der DSM-Sollwerte, melden ihren Stand ohne Wettlauf (ecc08dbe, dcb81d79)
- LCM fährt beim Stoppen mit zehn Sekunden Frist herunter, statt unbegrenzt zu warten (bedd2211)
- Let's Encrypt im Assistenten: Eingaben bleiben stehen, „Zertifikat anfordern“ ist nach Erfolg gesperrt, die Erfolgsmeldung steht in voller Breite (c4108fe2, f5d37cd0)
- Links in Mails sind immer vollständige Adressen (64bb173b)
- Paketkanäle Community, Beta und Enterprise sauber getrennt; die apt-Quelle wechselt beim Update von „stable“ auf „community“ (ddff6afd, 166974b9, d30e3f0d, 6ba8f0f8)
- Portwechsel zur Laufzeit übersteht belegte Ports, Bindefehler und gleichzeitige Änderungen; die Oberfläche folgt der neuen Adresse (946ba0f1, 034493ed, 1c93e0df)
- Programme, die LCM startet, erben die Berechtigung für Ports unter 1024 nicht mehr, Bubblewrap startet wieder (696fb460, 856c289b)
- Sandbox für Trivy startet unter Debian 13 wieder; die Meldung unterscheidet fehlendes Paket und Startfehler (0a4408f9)
- Schlüsselwechsel der Datenbank erfasst die DNS-Zugangsdaten für Let's Encrypt (25772d7f)
- Server aufnehmen auf Debian bricht nicht mehr mit „weder useradd noch adduser vorhanden“ ab (f94c113b)
- Zwei Meldungen zu Netzbereichen ohne Gedankenstrich (9c995ca6)
- „Alles aktualisieren“ hebt die rote Meldung nach einem gescheiterten nächtlichen Paketlisten-Lauf auf (b41b458d)
- „Sandbox nachrüsten“ klappt auch bei Trivy aus einer früheren Installation (73fd55b8)

### ♻️ Refactoring

- **ui**: keine Sperre der Netzbereiche aus der config.json mehr (ea0b125d)

### 🔧 Sonstiges

- **api**: Adressmodus, Ports und Schalter im Schema von /settings/global (005251b6)
- **apt**: Enterprise unter enterprise/lcm mit Suite enterprise veröffentlichen (48b93119)
- **apt**: Gegenprobe liest den öffentlichen Index von repo.techeve.de (7ffe076f)
- **deps**: update aquasec/trivy docker tag to v0.76.2 (1b1bb6c8)
- **e2e**: Adressblock mit Modus, Ports, Zugriff und Let's Encrypt aus den Adressen (118759b0)
- **e2e**: Assistenten-Mock übersteht das Ende des Tests (0fc7a6e5)
- **e2e**: Einrichtungsassistent und Einführung auf der Seite des LCM-Hosts (92dc19b2)
- **e2e**: Firewall-Hinweis auf Port 80 bei HTTP-01 (4c32bc85)
- **plan**: API-Vertrag für Assistent und config.json, P13–P16 in Arbeit (6b5ead19)
- **plan**: Adressmodus freigegeben, API-Vertrag, P1/P2/P4/P5 in Arbeit (d32d2fcb)
- **plan**: Agent- und MCP-Schalter, Onboarding-Karte, Ausstellen beim Speichern (P8–P13) (bbbc3673)
- **plan**: Assistent nach Handtest 2, P17–P19 (7af488a9)
- **plan**: Einführung nach Handtest 3 (P20) (812808f0)
- **plan**: Einrichtungsassistent Schritt für Schritt (P13–P15) (c37c1ba1)
- **plan**: Fehler aus dem ersten Handtest und Behebung (31226a6f)
- **plan**: Handtest 4 - neue Assistent-Schritte, feste Subscription-Adresse, Sandbox-Ursache (P21, P22) (8c9b555c)
- **plan**: Handtest 5 - Zertifikat ohne Namen, Kanalwahl mit Weiter (P23) (014c6c00)
- **plan**: Let's Encrypt stellt ein Zertifikat für alle Namen aus (521b11b7)
- **plan**: P1, P2, P4, P5 zu prüfen, P3 und P6 in Arbeit (301c17eb)
- **plan**: P10 und P11 zu prüfen (fec75712)
- **plan**: P12 zu prüfen (d9f23ccd)
- **plan**: P13 und P16 zu prüfen (220bea3e)
- **plan**: P14 und P15 zu prüfen (dc22070c)
- **plan**: P17 zu prüfen (36d0e353)
- **plan**: P18 zu prüfen (8dd777a5)
- **plan**: P19 zu prüfen (3c82ea28)
- **plan**: P20 in der Paketliste (e4b185df)
- **plan**: P22 zu prüfen (7bf802d1)
- **plan**: P23 zu prüfen (56d025b2)
- **plan**: P3 und P6 zu prüfen, P7 in Arbeit (6e87ffbd)
- **plan**: P8 und P9 zu prüfen (de181485)
- **plan**: Sandbox - Ambient-Capabilities je Thread (06576fc5)
- **plan**: Sandbox im Test bestätigt (c9b7fddb)
- **plan**: Testergebnis alpha.11 (1de7657b)
- **plan**: Testergebnis alpha.12 (3ae533bc)
- **plan**: Teststand Adressmodus, alle Pakete zu prüfen (1c672605)
- **plan**: Teststand alpha.10 (27165182)
- **plan**: Teststand alpha.4 (8d148a76)
- **plan**: Teststand alpha.5 (8bfa3ed4)
- **plan**: Teststand alpha.6 (8fbe3ebe)
- **plan**: Teststand alpha.7 mit Repo-Kanälen (2e22b840)
- **plan**: Teststand alpha.8 (c20e7579)
- **plan**: Teststand alpha.9 (6bef717b)
- **plan**: Ursache der fehlenden Sandbox (6e5ead14)
- **plan**: config.json synchron mit der Oberfläche (P16), kein dritter Zertifikatsweg (5ecf4b71)
- **plan**: setup_step mit session und Zurückgehen (04fa8ac9)
- **release**: Hinweise zu Patch-Versionen tragen den Text der Reihe (b0bb5b12)
- **release-info**: 2.3.0 mit Einrichtungsassistent, Debian-Support und Fehlerbehebungen (74a0e7df)
- **repo**: Kanäle nach Suite - community, enterprise unter /enterprise/lcm, stable als alter Name (b6457505)
- **test**: Trivy-Anleitung für Debian und Ubuntu prüfen und korrigieren (68e2a396)
- Adressmodus, Ports und Let's Encrypt aus den Adressen (d1569672)
- Anleitungen für eigene Zertifikate, Let's Encrypt, Port 443 und erlaubte Netzbereiche (104ad135)
- Anzahl der API-Endpunkte aktualisiert (5fed8b14)
- E2E für Zertifikate, Netzbereiche, Let's Encrypt und MCP-TLS (ab2561e1)
- Englische API-Beschreibung nennt das Anwenden der DSM-Einstellungen (be21a3a1)
- Plan Adressmodus um Ports, Port 80/443 und Assistent ergänzt (3a152ba0)
- Plan Adressmodus, Zugriff und Let's Encrypt in den öffentlichen Adressen (9a782542)
- Plan für eigene Zertifikate, Netzbereiche und ACME (2d45b5a7)
- Planstand eigene Zertifikate, alle Pakete gebaut (1b263332)
- Release-Hinweise für 2.3 erklären eigene Zertifikate, Let's Encrypt und Netzbereiche (6255c695)
- Schalter für Agent und MCP, MCP nur mit TLS, Onboarding-Karte und Einrichtungsassistent (20ead093)
- Ungenutzte TLS-Felder der Einstellungen entfernt (4697c693)
- community-Branch veröffentlicht in die Suite community (3561ac44)
- config.json im Gleichklang, Proxy-Vertrauen und Einrichtungsschritt in Anleitung und OpenAPI (951e09de)

## v2.2.1 - 2026-11-20

### 🐛 Bugfixes

- **profiles**: Der Abgleich der Berechtigungsprofile legt den SSH-Dienst auf Servern mit Socket-Aktivierung (z. B. Debian 13) nicht mehr lahm (6fd2ea53)

## v2.2.0 - 2026-11-20

### 🚀 Features

- **agent**: SSH-Härtung, Root-Login, SSH-Port, offene Ports und SSH-2FA auch für Agent-Server (795d7f48)
- **agent**: Web-Konsole über den lcm-agent (2737b7dc)
- **settings**: eigene öffentliche Adressen für Agent-Port und MCP-Schnittstelle (24ae1ef0)
- **users**: Konto beim Anlegen per Aktivierungslink einladen, eine Rolle je Konto (69a0b76a)

### 🐛 Bugfixes

- **ui**: Fenster nur schließen, wenn der Klick auf dem Hintergrund beginnt (81e76f6d)

### 🔧 Sonstiges

- **monitoring**: Abschnitt zum Werkzeug lcm-probe entfernt, Schreibweise Techeve in der Installationsanleitung (d9092507)
- **packaging**: lcm-probe nur noch im Beta-Kanal, nicht in Community und Enterprise (7ba6f3a2)
- **plan**: Agent-Server bekommen SSH-Funktionen und ein Terminal (133102e6)
- **release**: Hinweise für die Reihe 2.2 (072f0994)
- **release**: Prüfung auf interne Namen übergeht Commits, die schon auf community liegen (64aa0ded)
- **repo**: Schreibweise Techeve in Kanal-Metadaten, Skripten und Beschreibungen (f5c06096)

## v2.1.0 - 2026-11-20

### 🚀 Features

- **agent**: Agent merkt sich den Schlüssel des LCM-Zertifikats und meldet ihn (a8abdc1f)
- **api**: DSM-Sollwerte über POST /servers/:id/dsm/apply setzen (b6c32795)
- **cron**: eigener parser für cron-ausdrücke mit golden-test gegen robfig/cron (a4f85af2)
- **cron**: kleiner scheduler als ersatz für cron.Cron (c110205c)
- **dsm**: Firewall nur mit „alles verweigern“ als Schutz werten (a60aaa91)
- **dsm**: Firewall-Regeln des aktiven Profils am Server speichern (6e7142fb)
- **dsm**: Sicherheitseinstellungen auf Sollwert setzen (Client) (c338aeac)
- **dsm**: Sollwerte als Job setzen und das Gerät neu erfassen (16eb5317)
- **dsm**: TLS-Stufen 2 und 3 zuordnen (53a4e009)
- **dsm**: eingeschaltete Firewall ohne Regeln als Abweichung melden (f4d970a7)
- **security**: Portscan von LCM aus zeigt offene Ports und gleicht sie mit der Firewall ab (5b1436a8)
- **synology**: Speicher, Firewall und Sicherheitseinstellungen von DSM lesen, Logo und CPU richtig (d8818c13)
- **tls**: Eigene CA stellt das Server-Zertifikat aus, Agenten pinnen die CA (205ea3e2)
- **tls**: Eigenes Zertifikat vor Ablauf mit demselben Schlüssel erneuern, Alarm bei Ablauf (49550456)
- **ui**: DSM-Abweichungen auf Klick auf den Sollwert setzen (51e3d020)
- **ui**: Firewall-Regeln des DSM-Profils im Reiter Sicherheit zeigen (f81ed2be)
- **ui**: Root-Profil nennt den eingeschränkten Modus (72d26c49)
- **ui**: Sicherheits-Reiter für DSM und RouterOS (9fcc5bce)

### 🐛 Bugfixes

- **agent**: Abbruch erreicht auch wartende Kommandos, doppelte Befehls-IDs laufen nicht zweimal (e247a06a)
- **agent**: Ergebnis nach der serialisierten Größe kürzen, Anfang und Ende bleiben (e12c1125)
- **agent-paket**: Agent stoppt nur beim Entfernen und wechselt nach dem Upgrade selbst aufs neue Binary (49dd4bf9)
- **api**: Fehler 500 mit Ursache im Log, ErrNotFound bei Deep-Scan-Lauf und Sperrliste (406c3432)
- **apps**: Versionsnummer im Katalog beginnt an einer Wortgrenze (c22fadd2)
- **backup**: Fremder Datenbankpfad schon beim Hochladen abgelehnt (b4f8aa1b)
- **backup**: Läufe nacheinander, eindeutiger Archivname, Momentaufnahme gleich mit 0600 (d2a21b17)
- **capability**: Alles aktualisieren heilt eine gescheiterte Paketliste (251be374)
- **classify**: Farbcodes vor der Fehler-Einordnung ganz entfernen (59a2a0bc)
- **cve**: Alpine bekommt apk-purls mit Zweig und ein eigenes Ökosystem in der Frühwarnung (e6c2862f)
- **cve**: Unbekannte Schwere fällt auf unknown zurück statt auf critical (83243343)
- **deps**: update module golang.org/x/crypto to v0.59.0 [security] (8e1ec531)
- **dns**: Gesetzte DNS-Server gelten auch in Proxmox-Containern und nach einem Neustart (7584567b)
- **docker**: Veröffentlichte Ports an IPv6-Adressen in Klammern erkennen (efe98be5)
- **dsm**: DoS-Schutz über configs mit den Netzwerkschnittstellen lesen (07e0019b)
- **dsm**: Feldnamen von DSM 7.3, CSRF statt XSS, TLS-Stufe als Nummer (4b19c82e)
- **dsm**: Firewall-Regeln in ihrer Reihenfolge werten, „1 Regel“ (19ad0392)
- **dsm**: TLS-Stufe 1 ist moderne Kompatibilität (e2daa109)
- **firewall**: IPv6-Freigaben mit Quelle stehen im ufw-Status ohne (v6) (74073b8e)
- **firewall**: nftables-Include nur auf echten Zeilen erkennen (91267fd4)
- **firewall**: ufw ohne IPv6 lässt reine IPv6-Freigaben mit Hinweis aus (8faa7f06)
- **firewall**: ufw-Abgleich vergleicht Quellen und erkennt Regeln ohne Port (9435de3b)
- **groups**: Verwalter löschbar, Gruppe mit Alarmregel auflösbar (502298a1)
- **harden**: Rücknahme nach gescheiterter Dienstprobe stellt Gruppe und Modus her (53ccc74f)
- **helper**: SFTP-Konten im eingeschränkten Modus ohne Shell und mit ForceCommand (829f7ead)
- **helper**: profile-acl meldet ein gescheitertes erstes setfacl (da3b34a9)
- **helper**: profile-apply lehnt ALL in jeder Form und Root-Kommandos ab, repo-add lehnt trusted ab (d3f99cbb)
- **i18n**: Gedankenstriche werden zum Bindestrich statt zu verschwinden (b9e9a9e3)
- **jobs**: Warteschlange prüft die Belegung im Speicher und gibt nach einem Abbruch nur einmal frei (23b64876)
- **kernel**: Abgleich mit dem laufenden Kernel an Trennzeichen, Arch, Alpine und SUSE angeglichen (5292be86)
- **konsole**: Mitschnitt behält Anfang und Ende der Sitzung (989dcb60)
- **lcm-host**: Paketläufe auf dem LCM-Host als eigene Unit, Ergebnis nach dem Neustart, dpkg --audit vor dem Erfolg (3b5bd1f1)
- **linuxuser**: deaktivierte Benutzer laufen ab und verlassen die Profilgruppen (3a88fb9a)
- **logging**: Rotation komprimiert den Altstand im Hintergrund (9a8cde32)
- **packaging**: gültige Beta-Versionen für die Agent-Pakete in apk und Arch (1ceb8a69)
- **perm-sync**: Nur gemeldete Abweichung steht nur bei Änderung im Audit (9c14aa2b)
- **pins**: Abgleich gibt nur Holds frei, die LCM selbst gesetzt hat (e431014a)
- **profile**: Nur Zeichen, die auch der Helper annimmt, und kleinere Korrekturen (0b5c387b)
- **profile**: Pfade, die Root bedeuten, für Datei- und Verzeichnisregeln sperren (67ac13cc)
- **profile**: Profil-ACLs vor groupdel mit dem Gruppennamen zurücknehmen (f0b7f5c9)
- **profile**: Root-Programme auch unter Nebennamen, weitere Root-Pfade gesperrt (cb18fa58)
- **profile**: sudo-Regeln nach Zielbenutzer und Kommando entdoppeln (26255b84)
- **profile**: zugewiesenes Berechtigungsprofil lässt sich nicht löschen (8bbb19ab)
- **rechte-soll**: Härtung vollständig prüfen, Symlinks nie folgen, ACL samt Rechten (da684d8a)
- **regeln**: Vorrang der Gruppen gilt auch für geplante Firewall- und APT-Cache-Regeln (c013e3a3)
- **remote**: Agent-Download mit Schlüssel-Pin statt blindem -k (985f70ea)
- **repos**: HTTP-Rückweg der Paketquellen stellt URLs nur als Ganzes zurück (0116ad14)
- **rotation**: Backup-Passphrase, Abo-Schlüssel und Frühwarn-Befunde umschlüsseln (52e61d7f)
- **rules**: Regeltyp Skript läuft als root, im eingeschränkten Modus mit Grund übersprungen (e3f37507)
- **sandbox**: Trivy behält Proxy und eigene Zertifikate (8d344bcb)
- **sandbox**: Trivy ohne LCMs Umgebung, mit absolutem Pfad und Trenner (d963a4ba)
- **scheduler**: Feste Uhrzeiten statt @every für Alarm-Auswertung, Frühwarnung und Update-Prüfung (f10ef7ae)
- **scheduler**: Update-Prüfung je Host zu eigener Minute (41c67883)
- **security**: Anmeldesperre räumt abgelaufene Einträge auf, Erfolg leert den Adress-Zähler nicht (91a2cb06)
- **security**: Anwendungen je Server mit Sichtbereich, globale Pins nur mit Sicht auf alle Server (c43bf61d)
- **security**: Backup-Verzeichnis auch im Backup-Formular geprüft, Restore nur mit DB-Pfad im Datenverzeichnis (0d605cf4)
- **security**: Client-Adresse vom rechten Ende der Proxy-Kette, leere trusted_proxies vertraut niemandem (3c18af77)
- **security**: Demo-Sperre vergleicht den Pfad so, wie Fiber routet (aef6de67)
- **security**: Eingabeprüfung liest den Medientyp wie Fiber (187a63ec)
- **security**: Eingabeprüfung über jedes Vorkommen eines Parameters und Formular-Rümpfe (98b5d21b)
- **security**: Zählertabelle des API-Key-Limits hart begrenzt (96a5902a)
- **server**: Löschen räumt jede Tabelle mit server_id oder server_ref (269a263b)
- **speicher**: Prognose rechnet mit dem Tag statt mit der Stelle im Verlauf (422e5e35)
- **spread**: Verteilte Läufe lesen den Server nach dem Warten neu (7c8ec0e1)
- **ssh**: Ausgabe-Wrapper weicht bei vollem /tmp auf /dev/shm und /run aus, sonst direkt (397e101a)
- **ssh**: Läufe mit Hintergrundprozessen warten unter BusyBox und dash nicht mehr auf deren Ende (d657aa33)
- **ssh**: Schreibprobe des Wrappers mit echo statt printf (782ebcbd)
- **ssh-2fa**: Arch legt den Passwort-Stack still, RHEL 9 scheitert nicht mehr an 50-redhat.conf (97cf422e)
- **synology**: Fehlender DoS-Schutz ist ein Hinweis, kein Befund (ff6317db)
- **synology**: Pin nur am Server-Zertifikat, Anmeldung per POST (2ad91dff)
- **time**: chrony auf Alpine erkannt, conf.d und sources.d gelesen und beim Setzen bereinigt (87d90a1c)
- **tls**: Healthcheck und lcm-probe vergleichen das Zertifikat Byte für Byte (41a6c6d7)
- **ui**: APT-Cache wartet nur auf die eigenen Jobs (1a482a4a)
- **ui**: Auswahlfeld und Schalter übernehmen den Wert vom Aufrufer (be29771d)
- **ui**: Gruppenliste lädt nach einem Job nicht alle Gruppendetails neu (a6ae6175)
- **ui**: Paketliste sortiert alle Pakete, bevor sie abschneidet (1a893a63)
- **ui**: Profil-Dialog übernimmt keine aufsteigenden Ereignisse der Schalter (cdbd74ca)
- **ui**: Service Worker behält den Cache des vorigen Builds bis zum Neuladen (8ae873c5)
- **ui**: watchJob fragt nach jedem Resync den Stand des Jobs ab (3b5c2f26)
- **users**: SSH-Keys mit Optionen davor zählen mit (dc294b6c)

### ♻️ Refactoring

- **helper**: vorlage des lcm-helper als eigene shell-datei (49989a2c)
- **scheduler**: eigenes cron-paket statt robfig/cron (420b9bf0)
- **storage**: backup-momentaufnahme über DatabaseRepository.SnapshotInto (5961b0eb)
- **storage**: fehlschlag-zähler über ServerRepository.MarkUnreachable (b13f249d)

### 🔧 Sonstiges

- **appdocs**: Paket-Pins lösen nur LCMs eigene Holds (c4a74abe)
- **changelog**: drei Einträge ohne interne Namen (04c892bb)
- **ci**: feste Versionen für Werkzeuge und Images, von Renovate gepflegt (c0b20a2d)
- **deps**: update dependency vite to v8.3.7 (89040aa0)
- **deps**: update go module directive to v1.27.4 (f1e08ae7)
- **deps**: update vertrauenswürdige patch-updates (91f41f3e)
- **dsm**: Firewall-Soll und Regelliste beschreiben (0137d32e)
- **dsm**: Reihenfolge der Firewall-Abschnitte und Regeln ohne enable (4501029f)
- **dsm**: Sollwerte auf Klick setzen beschrieben (00dcf69c)
- **helper**: gerenderten lcm-helper mit shellcheck prüfen, befunde behoben (04f89f12)
- **reference**: robfig/cron durch internal/cron abgelöst (52fa0bde)
- **release**: Hinweise zu LCM 2.0 nennen Zertifizierungsstelle, DSM, Portprüfung, R5 und R6 (918de997)
- **release**: Hinweise zu LCM 2.0 nennen die Korrekturen am Agenten (2ab027d2)
- **release**: Hinweise zu LCM 2.0 nennen die Korrekturen aus R2 (8e70f975)
- **release**: Hinweise zu LCM 2.0 nennen die Korrekturen aus R3 (5540b4a5)
- **release**: Hinweise zu LCM 2.0 nennen die Sicherheitskorrekturen (2af3df2c)
- **release**: keine internen Namen in Changelog, Release-Hinweisen und Commit-Betreffen (94b90e8b)
- **release-info**: DNS-Fix in den Hinweisen zu 2.1 (35699f46)
- **renovate**: indirekte Go-Abhängigkeiten mitpflegen (0ec817ae)
- **renovate**: testdata nicht als Abhängigkeit pflegen (fcc39997)
- **scheduler**: Auslöse-Test wartet auf das Ende des Aufräum-Jobs (a7f98c92)
- **security**: Helper-Prüfungen, gesperrte Pfade, SFTP und Trivy-Umgebung (955a7a77)
- **security**: X-Forwarded-For von rechts, leere Proxy-Liste vertraut niemandem (77299cd7)
- **self-update**: Auf den Start des Update-Jobs warten statt auf die Phase (5cc77017)
- job helper-shellcheck für lcm-helper und paket-skripte (2c421a7d)
- quelle des lcm-helper und job helper-shellcheck beschrieben (fdc98ff2)
- shell-skripte immer mit lf auschecken (86bf922e)

## v2.0.0 - 2026-11-09

### 💥 Breaking Changes

- **api**: Browser-Anmeldung per Kopfzeile oder Cookie, der Bearer-Login entfällt (a0f74c63)

### 🚀 Features

- **api**: Befehlsvorschau für DNS, Zeit, Pins, Werkzeuge, Verzeichnisse und LCM-Host (22d02c60)
- **api**: Befehlsvorschau für Docker-Aktionen und Server-Konten (726d9ba4)
- **api**: Befehlsvorschau für Firewall, SSH-Port, Root-Login und SSH-Härtung (86c549f4)
- **api**: Befehlsvorschau für Paketquellen und APT-Cache (ddecf2c2)
- **api**: Befehlsvorschau für Server-Aktionen (ddc29f9c)
- **api**: Befehlsvorschau für fail2ban, CrowdSec und SSH-2FA (6ad3f5fe)
- **api**: Eingabeprüfung für alle Felder: SQL-Suchmetrik, Zahlengrenzen, strenge IP-, Netz- und IPv6-Prüfung (7a4ca7b9)
- **api**: Fehlercodes statt deutscher Freitexte in allen API-Fehlern (bdc36107)
- **api**: Listen mit Filter, Sortierung und Blättern im Backend, ETag, Mandantentrennung (c281f38c)
- **api**: Vorschau nennt die Wirkung von Root-Login und Pins (f875d644)
- **api**: is_lcm_host und Scanner-Stand für die LCM-Host-Karte, Demo-LCM-Host heißt lcm-host (3e486e08)
- **auth**: Cookie-Sitzung mit CSRF-Schutz und Sprache am Konto (5443c04e)
- **dns**: bis zu vier Nameserver je Server (41c18a7f)
- **events**: Ereigniskanal per WebSocket und Dashboard-Aufruf (b327a011)
- **jobs**: Job ansehen öffnet das Fenster auf der aktuellen Seite (2b6bcaa7)
- **jobs**: SSH-Sitzung zeigt Kommandos und Ausgabe schon während des Laufs (ce8366d4)
- **mail**: Verschlüsselung als Auswahl (TLS, STARTTLS, Keine) und Absender mit Anzeigenamen (e549ebbf)
- **monitoring**: LCM misst, wie lange Schreibvorgänge auf die Datenbank warten und wie lange Anweisungen brauchen, und stellt die Zahlen unter /api/v1/system/db und für Prometheus unter /metrics bereit (ed2746ef)
- **platform**: Ubuntu 26.04 LTS im Lebenszyklus (097827ac)
- **probe**: Das neue Paket lcm-probe zeichnet den LCM-Host alle 2 Sekunden und die Datenbank jede Minute dauerhaft auf, erkennt Stillstände und wertet alles selbst aus, auch als HTML mit Diagrammen (7e4e80d1)
- **repos**: Vor der HTTPS-Umstellung prüft LCM die Spiegel und stellt nur die ausgewählten Quellen um (a4c73859)
- **restricted**: Neustart läuft auch im eingeschränkten Modus (4924eae3)
- **status**: fehlgeschlagene Aktionen wirken auf den Serverstatus (c5b92409)
- **trivy**: Eine neuere Trivy-Version wird angezeigt und lässt sich mit einem Klick einspielen (1bd219bf)
- **ui**: Anmeldung im Browser im Arbeitsspeicher oder per Cookie, Karte und einmalige Frage (4a79a0bb)
- **ui**: Apps im Serverdetail sichern und aktualisieren (e2ca1478)
- **ui**: Assistent „Server hinzufügen“ für SSH, Agent, RouterOS und DSM, dazu Neu verbinden (ab543fe2)
- **ui**: Befehlsvorschau aus dem Backend für Konfigurations-Aktionen (40935525)
- **ui**: Befehlsvorschau für SSH-Härtung, 2FA-Entfernen und Deep-Scan-Werkzeuge; APT-Proxy weist API-Geräte ab (7a9ab2a4)
- **ui**: Betriebsfähigkeit und Sicherheit bleiben eingeklappt, bis etwas zu tun ist (81741c12)
- **ui**: Container-, Benutzer-, Deep-Scan- und Speicheraktionen im Serverdetail (2e2654cd)
- **ui**: Dashboard und Jobs-Seite (91cac1b0)
- **ui**: Dateien vorkomprimiert ausliefern, Grenzwert für das Start-JavaScript in der CI (dd884c68)
- **ui**: Der Zwei-Faktor-Code steht bei der Anmeldung mittig (f0fa73d5)
- **ui**: Doku mit Seitenliste, Abschnittsankern und sicherer Darstellung (908dc3b6)
- **ui**: Eingabefelder mit Zeichengrenze und Nur-Ziffern-Modus (497fd908)
- **ui**: Eingabeprüfung im Server-Assistenten, bei Sicherheitswerkzeugen und Pins, Namenskonflikt am Feld, Tests (a2cfd7dc)
- **ui**: Eingabeprüfung in Gruppen, Linux-Benutzern, Konto und Anmeldung (749f324b)
- **ui**: Eingabeprüfung in allen Einstellungsbereichen, API-Schlüssel mit Höchstlaufzeit (260f68cd)
- **ui**: Einstellungen Benachrichtigungen, Alarme und Ereignisse (ee6e17b4)
- **ui**: Einstellungen CrowdSec und Allowlists (4daca7d3)
- **ui**: Einstellungen Repositories, APT-Cache und Apps (d7f17ee8)
- **ui**: Einstellungen System mit Allgemein, Abo, Backups, Zeit und DNS (0981def3)
- **ui**: Einstellungen Zeitpläne und Eigene Aktionen (650d21a8)
- **ui**: Einstellungen Zugang mit Benutzern, API-Schlüsseln, MCP und Sicherheit (30052081)
- **ui**: Fehler im offenen Fenster bleiben im Fenster (ebefdeab)
- **ui**: Feldbreiten in Konto, Linux-Benutzern, Gruppen und Assistent; Feinschliff (a2133fc8)
- **ui**: Feldbreiten nach Inhalt und feste Inhaltsspalte für Einstellungen (247009f5)
- **ui**: Fenstergröße ml und dezentes Info-i für Erklärungen (a18144dd)
- **ui**: Firewall-Editor mit TCP/UDP-Zeile, strenger Quellenprüfung und Feldfehlern (adb59893)
- **ui**: Gerüst für das neue Frontend und API-Fehler mit Code (1b00e0f9)
- **ui**: Gestaltung nach ZPO-Linie, Serverdetail in der bisherigen Gliederung (7bc58f6e)
- **ui**: Grundbausteine für Router, i18n, API, Ereigniskanal und Service Worker (575bbeb1)
- **ui**: Gruppenseite mit Liste, Detail, Zeitplänen und Regeln (759c1bcb)
- **ui**: Info-Fenster kompakter, „Jetzt prüfen“ antwortet neben dem Knopf (bf7794bd)
- **ui**: Karte Betriebsfähigkeit zeigt je Bereich eine Zeile, Paketstand, Quellenwarnung und Job-Ausgabe (b8a52b0a)
- **ui**: Komponenten und Katalog mit drei Designrichtungen (b7d54e15)
- **ui**: Konto, Anmeldung und Assistenten mit lcm-notice und Speicherleiste (4d29e68d)
- **ui**: Kontoseite meldet Passwort und 2FA in der Befehlspalette an (fcba1078)
- **ui**: Linux-Benutzer dichter, Tabellen mit Seiten, Fenster zweispaltig (50e77a4c)
- **ui**: Linux-Benutzer, Profile und Regelbausteine (Zwischenstand) (31bde9e6)
- **ui**: Mein Konto mit Profil, Passwort, 2FA und Darstellung; Pflichtschritt führt zum Ziel zurück (1df23555)
- **ui**: Menüpunkt heißt Subscription statt Abo (f7883476)
- **ui**: Paket-Pins, Versionswahl, Paketquellen, unbekannte Apps und alle Servereinstellungen im Serverdetail (cef1d014)
- **ui**: Popover, Dialoge, Schubladen und Meldungen blenden kurz ein und aus (e5b718cb)
- **ui**: Reiter Jobs und Repositories im Serverdetail (a66bc4b8)
- **ui**: Reiter Pakete mit Serveraktionen, Vorschau und Bestätigung (21ae1ce1)
- **ui**: Reiter Snaps, Container, Apps, Benutzer, Sicherheit, Deep-Scan, Speicher und SSH-Sitzungen (79442635)
- **ui**: Rückfrage, bevor ungespeicherte Änderungen beim Seitenwechsel verloren gehen (c6359401)
- **ui**: Seiten, Server, Gruppen und Reiter blenden beim Wechsel kurz ein (b0577cf6)
- **ui**: Selbst-Update mit Hinweisbalken, Info-Fenster mit Version und Impressum, Seitenkürzel und Pfeiltasten (4f01150d)
- **ui**: Servereinstellungen schmaler, mit Hinweisen und Eingabeprüfung (8e433c16)
- **ui**: Serverliste mit Befunden, Kennzeichen und Proxmox, Jobfilter Ausgelöst von, Regeln je Zeitplan, Apps-Schalter (a359acbe)
- **ui**: Serverseite mit Liste, Detailkopf, Aktionsleiste und Übersicht (9a8d4278)
- **ui**: Serverübersicht mit Hardware/Netz und System, LCM-Host-Karte und Gruppenzuordnung (e93ccccc)
- **ui**: Shell mit Hauptmenü, Befehlspalette, Anmeldung und Einstellungen (f40c91d4)
- **ui**: Sicherheit des Servers – Firewall-Editor, Sicherheits-Tools, SSH-2FA, Verzeichnisrechte und CVE-Herkunft (1a5916f9)
- **ui**: Sicherheit und Container als neue Seiten (53b98abf)
- **ui**: Terminal und Servereinstellungen im Serverdetail (220a6eaa)
- **ui**: Texte für Linux-Benutzer, Profile und Regelbausteine (155c8945)
- **ui**: Toast am Jobende mit Link, Dauer zählt mit, Update-Stand unsicher statt „Alles aktuell“ bei handlungsunfähigen Servern, Kernzahl im Singular (4bc8ab71)
- **ui**: Toaster, Speicherleiste und Systembänder nach Ansatz B (23aa504e)
- **ui**: Verschlüsselung als Auswahl mit Warnung bei Klartext, Absender mit Anzeigenamen, Doku (e1c69a85)
- **ui**: Zustände am Server als Band im Kopf (8cb58935)
- **ui**: eine Designrichtung – hell wie „Ruhe“, dunkel wie „Leitstand“ (02f9af95)
- **ui**: gemeinsame Eingabeprüfung mit Grenzen wie im Backend (ce5c5a6d)
- **ui**: gemeinsame Prüfhelfer, Zeichengrenzen in Passwort-, Cron- und Suchfeldern (330d9c73)
- **ui**: lcm-notice für feste Meldungen, Fehler über dem Fensterfuß (53cd807b)
- **ui**: neue Einträge in Live-Listen blenden ein, aktive Serverzeile wieder markiert (7be03d87)
- **ui**: schmale Serverliste mit Ampel und OS-Logo ohne Überschrift, Logo vor dem Namen (915fa924)
- **ui**: öffentliche Aktivierung für LCM-Konto und Linux-Benutzer, Passwort zurücksetzen (bb53188f)
- **ui**: „+2 weitere“ auf der Containerseite klappt alle Server auf (0f556601)
- **update**: Fenster nach dem Update beginnt mit einem handgeschriebenen Text (50fe048e)
- **update**: Hinweise zur neuen Version als Fenster nach dem Update (4bf693f6)
- **update**: Während des LCM-Updates sind alle Aktionen gesperrt, das Update-Fenster bleibt mit dem Fortschritt offen (0a6f8d82)
- Binary liefert die neue Oberfläche unter strenger CSP aus (acdcdaa8)

### 🐛 Bugfixes

- **advisory**: Die Frühwarnung scheitert nicht mehr an „database is locked“ (1567d69a)
- **anmeldung**: Prüfung nachgezogen, API-Referenz ohne Bearer-Login, Hinweis zur Sitzungsdauer korrigiert (8f9a2330)
- **api**: Jobverlauf filtert nach allen Arten, die die Oberfläche anbietet (SSH härten, Onboarding, ACL, Rechte-Abgleich) (9c3cd9b5)
- **api**: Längen-, Zeichen- und Bereichsprüfung für Einstellungen, Bausteine, Alarmregeln, Anmeldung und E-Mail-Kanal (d1328390)
- **api**: Zugriffsprotokoll zeigt den Status von API-Fehlern richtig an (34934ab6)
- **api**: abgebrochene Verbindungen stehen nicht mehr als 502 im Protokoll (d4aa19c8)
- **api**: doppelte Namen von Gruppen, Eigenen Aktionen und Kanälen als 409 statt 500, Auffangnetz für Eindeutigkeitsfehler (c0b0838f)
- **capability**: Erledigte Warnungen verschwinden von selbst (5d76c7d7)
- **ci**: Merge von community nach enterprise rollt das Paket aus, ohne Tag (42e317b3)
- **crowdsec**: Allowlist trennt Adressen und Netze, CrowdSec startet wieder (f1cefdd9)
- **cve**: Die Trivy-Datenbank kommt kurz nach dem Bau an und stört keinen Scan mehr (73f549dd)
- **db**: Gleichzeitige Schreibvorgänge warten aufeinander statt mit „database is locked“ abzubrechen (09bb2a3c)
- **docker**: Ein geladenes Image gilt erst als aktuell, wenn der Container es nutzt (7ff047f2)
- **firewall**: Bemerkung, Quellen und Regelzahl begrenzen statt still zu kürzen (74d3ab41)
- **helper**: Portwechsel im eingeschränkten Modus behält im Übergang Port 22 (bd93b623)
- **i18n**: Übersetzungen für auth.csrf_invalid und auth.language_invalid (c7dc520f)
- **lcm-host**: Trivy-Einrichtung lässt sich wiederholen (d8944bbb)
- **packages**: Entfernte Pakete zählen nicht mehr als installiert (3d864c67)
- **pakete**: Paketnamen behalten ihre Schreibweise, Trivy-Datenbank gleich nach der Einrichtung laden (137576d4)
- **probe**: Der Bericht von lcm-probe nennt auch einen Umzug des Containers auf einen anderen Host, der nur Sekunden dauert (0abacb84)
- **probe**: Die CPU-Anteile im Container stimmen in lcm-probe, zusammen nie mehr über 100 % (60e3536b)
- **probe**: Die Diagramme im HTML-Bericht von lcm-probe zeigen den ganzen Zeitraum, kurze Läufe wie die Alarm-Auswertung stehen nur noch als Zahl darin (d4bed69d)
- **profiles**: Regelbausteine gehen beim Speichern eines Profils nicht mehr verloren (d62a4eb7)
- **remote**: Dienst-Stopp wartet nicht mehr auf offene Agent-Verbindungen (ed5a9e69)
- **repos**: Die HTTPS-Umstellung erkennt scheiternde Paketquellen und rollt zurück (49c80d05)
- **restricted**: Fehlermeldung landet nicht mehr als LAPI-URL, Einrichtung prüft vorher den Helper (8d71f8a6)
- **restricted**: Helper prüft Werte als Ganzes und den Regelsatz vollständig (22f41117)
- **restricted**: Helper und Whitelist des LCM-Hosts werden beim Paket-Update erneuert (3d2f1fdd)
- **restricted**: Paketkanal, Sicherheits-Tools, Firewall, Pins und alte Kernel laufen im eingeschränkten Modus (4352d1cb)
- **server**: Update-Prüfung meldet Fehler, Ziel-Bereinigung auch eingeschränkt, EPEL für fail2ban, Adressen ohne Container-Netze (80850db7)
- **servers**: Docker-Ports an der Firewall vorbei stehen als Zahl, die Liste klappt man bei Bedarf auf (67d7ab7e)
- **settings**: ungültiger CVE-Zeitplan ist ein Eingabefehler, kein 500 (dd3106cb)
- **sicherheit**: fail2ban-Einrichtung meldet keinen Erfolg, wenn das Paket fehlt (2ad25168)
- **ssh**: Ein hängender Server hält Seiten und Jobs nicht mehr auf (4648839b)
- **ssh**: Härtung setzt sich gegen fremde Einstellungen wie cloud-init durch (4c90b6ae)
- **ssh**: Rechte einschränken auch auf sudo-rs (Ubuntu 26.04), Rücknahme räumt die Temp-Datei weg (3b87060d)
- **ssh**: Root-Login und Portwechsel reißen socket-aktivierten sshd nicht mehr ab (195428a6)
- **status**: Regel-Fehler heilt nur der Health-Ping derselben Quelle (654b9a04)
- **status**: zypper wie apt auswerten, Netzwerk-Hinweis ohne APT-Bezug (5e0a89a9)
- **subscription**: Kein Wechsel auf einen Paketkanal, der eine Feature-Version zurückliegt (45109883)
- **ui**: Barrierefreiheit ohne Ausnahmen: Name enthält sichtbaren Text, Überschriften ohne Sprung, Kontrast im dunklen Thema (b3d18fb6)
- **ui**: Bestätigungsfenster bleibt auch bei langer Vorschau bedienbar (a5e1f7f7)
- **ui**: Dashboard verlinkt Jobs nur mit jobs:read (4a86554d)
- **ui**: Doku leitet beim Wechsel ins Hauptmenü nicht mehr zurück (b6a5de2a)
- **ui**: Eingeklappte Erklärspalte steht sofort eingeklappt da (8af24478)
- **ui**: Einstellungen zeigen beim Wechsel keinen alten Abschnitt mehr (54f3d932)
- **ui**: Erklärspalten unter der Reiterleiste, Kopf und Reiter springen nicht mehr (e4501c58)
- **ui**: Erklärung im Aktionen-Menü ohne style-Attribut, das die CSP verwirft (34f97085)
- **ui**: Escape in der Auswahlliste schließt nicht mehr das ganze Fenster (7c20baf3)
- **ui**: Frühwarnung mit lokaler Kopie ohne Spiegellauf sagt „noch nie gespiegelt“ statt „ausgeschaltet“ (d92200c7)
- **ui**: Gruppenliste kompakt mit Ampel, Doppelpunkt in der Erklärspalte (2c648c8c)
- **ui**: HTTPS-Umstellung nur auf APT-Servern, Erklärung am Einrichten-Knopf der Sicherheits-Tools (95219e65)
- **ui**: Hinweise über offenen Fenstern, gesperrter Hauptknopf erkennbar, Fenster ohne Fokusrahmen beim Öffnen (208265a4)
- **ui**: Jobende wird auch gemeldet, wenn der Job vor dem Abonnement fertig war (2f2f2603)
- **ui**: Karte Betriebsfähigkeit nennt Prozess und PID der Sperre und verlinkt den Job nur mit jobs:read (f0867c38)
- **ui**: Karte Betriebsfähigkeit ohne Trennlinien zwischen den Zeilen (2365465c)
- **ui**: Klick im Feld „+2 weitere“ führt auch in Safari zum Server (fe3423c3)
- **ui**: Liste der Auswahl mit Tippfilter bleibt beim Scrollen offen und folgt dem Feld (af4a476e)
- **ui**: Löschen von Allowlists und CrowdSec-LAPIs und Testversand an Kanäle fanden ihren Eintrag nicht (Zahl gegen Text verglichen) (2de554f7)
- **ui**: Meldungs-Demo hebt bei zwei Ereignissen die richtige Regel hervor (1b30af4b)
- **ui**: Passwortprüfung nennt den Grund und die Stärkeanzeige folgt der Regel des Servers (edf0abdb)
- **ui**: Pos1 und Ende springen im Hauptmenü zum ersten und letzten Eintrag (f1e54a2d)
- **ui**: Regeln je Zeitplan mit Blase, Apps-Schalter in der Namensspalte, Pfeiltasten auch in eingebetteten Shadow DOMs (a4bdc112)
- **ui**: Reiter Jobs und „Job ansehen“ in Meldungen nur mit jobs:read (7ecbffd5)
- **ui**: Rücksprung bleibt beim Wechsel der Anmeldung im Browser erhalten (0d641297)
- **ui**: Server und Art in der Jobtabelle anzeigen (9595183e)
- **ui**: Serverkopf und Aktionen nach Rückmeldung (2b9c857d)
- **ui**: Serverliste und Pakete-Reiter ändern die Adresse außerhalb des Renderns (7340666b)
- **ui**: Suche im Reiter Pakete filtert schon beim Tippen (76691ec6)
- **ui**: Suchfelder in Serverliste, Paketen und Gruppenzuordnung über die volle Breite; doppelte Übersetzungen nach Zusammenführung entfernt (e972df7f)
- **ui**: Tabellen ohne leere Spaltenköpfe, im Spaltenwähler stand bisher ein leerer Eintrag (af44592c)
- **ui**: Tabellenzellen auf Sicherheit und Container zeigen Links und gedämpften Text richtig (ea2e5bc2)
- **ui**: Tabellenzellen der Betriebsreiter schmaler und lesbar; Parität ergänzt (a424687b)
- **ui**: Tabellenzellen mit Luft über und unter zweizeiligem Inhalt (df83d2e7)
- **ui**: Terminal nur, wo es eine Konsole gibt, Scan-Fehler sichtbar, Kernel-Aufräumen nur auf apt, schmale Serverliste (83d63b2b)
- **ui**: Terminal unter strenger CSP mit Schrift, Farben und Cursor, sauberes Wiederverbinden (0441b49f)
- **ui**: Toast weicht der Speicherleiste aus und verdeckt den Speichern-Knopf nicht mehr (2f2851d8)
- **ui**: Updates-Spalte zeigt auch 0 als graue Marke (c545011a)
- **ui**: Warnung zu Alarmregeln ohne Kanal im Singular und mit Test auf der Seite (649e3a5a)
- **ui**: Zahlenspalten, Familienname und Abstände auf der Linux-Benutzer-Seite (c3d16c1c)
- **ui**: gespeicherte Befunde bleiben sichtbar, wenn der Scanner fehlt (b0e2b5d3)
- **ui**: lange CVE- und Meldungstitel kürzen statt in die Nachbarspalte zu laufen (cb75e80b)
- **ui**: tolerierter Ausfall in der Serverliste auch im Dunkeln erkennbar (c6ebe69e)
- **ui**: „Rechte einschränken“ sagt wieder, was danach gilt, wogegen es nicht schützt und dass es nicht per Klick rückgängig geht (9349642b)
- **users**: Hinweis „Abgleich steht aus“ verschwindet nach dem Abgleich von Hand (6f38681f)
- Befunde aus der Abschlussprüfung (d2e345b6)

### ⚡ Performance

- **probe**: Ein Tag braucht in lcm-probe gepackt rund 3 statt 9 MB (579b3867)

### ♻️ Refactoring

- **tlsx**: Zertifikats-Pinnung des Healthchecks für lcm-probe freigeben (17ee7b04)
- **ui**: CSS aufgeräumt, Dialoge und Hilfsklassen an einer Stelle (bb2a19d5)
- **ui**: Hinweisblöcke der übrigen Seiten auf lcm-notice (b9279b83)
- **ui**: Rückfrage beim Seitenwechsel läuft über das Register unsaved, nur bei Benutzeraktionen (6a4cfcdb)
- **ui**: Seitenschubladen durch mittige Fenster ersetzt (f29750f6)
- **ui**: lange Funktionen geteilt, Tabelle typisiert, Reste entfernt (86d4919f)
- **ui**: ungenutzte Stile der Einstellungsbausteine entfernt (4e8f9ce4)

### 🔧 Sonstiges

- **ci**: CI, Docker und Doku auf die neue Oberfläche in ui/ umstellen (214e525a)
- **commits**: von Git erzeugten Merge-Betreff zulassen (301f7685)
- **deps**: update dependency svelte to v5.57.3 (db84ef21)
- **e2e**: Benutzer, Speicher, Apps, Jobs und Einstellungen am Server (3a8bd41a)
- **e2e**: Container, Doku, Jobs, Einstellungen (Allgemein, Zeit, Abo) und Rahmen (68b236b6)
- **e2e**: Einstellungen: Paketquellen, Caches, Allowlists, Aktionen, Anwendungen, Schlüssel (1ce8fb31)
- **e2e**: Linux-Benutzer, Einstellungen-Benutzer und Servergruppen (f3747d4f)
- **e2e**: Pakete, Pins, Kernel, Sicherheit, Firewall und Bestätigungen am Server (767bb21a)
- **e2e**: Playwright-Suite für die neue Oberfläche: Grundlage, Anmeldung, Dashboard, Serverdetail, Sicherheit, Alarme (e68d1b9a)
- **e2e**: Regelbausteine und Berechtigungsprofile (323955ae)
- **e2e**: Suite läuft auch in Firefox und WebKit (07e367c4)
- **e2e**: Tastatur, Barrierefreiheit, Rückfrage bei ungespeicherten Änderungen, CSP und Feldfehler der API (fdf9d9f6)
- **e2e**: Wartebedingungen in Gruppen- und Paletten-Test, damit sie unter Last nicht wackeln (6297637f)
- **intern**: Abschnitt E2E-Übertragung: Befunde, offene Punkte und gestrichene Tests (a21076ea)
- **intern**: Commit-Verweise auf den bereinigten Stand (8b54f425)
- **intern**: E2E-Übertragung: erledigte Lücken aus „nicht entschieden“ nach „Behoben“ (36814aa4)
- **intern**: Ergebnis des Funktionstests festhalten (ee4cbe80)
- **intern**: Nachträge zum Funktionstest und Entscheidungen festhalten (055044e5)
- **intern**: Plan, Fahrplan und Backend-Probleme auf die zwei Anmeldewege gebracht (b6e447a9)
- **plan**: Designentscheidung für Release B festgehalten (6f5da6a3)
- **plan**: Fahrplan mit Releases A, B, C (b381faf3)
- **plan**: Monitoring-Plan übernommen, Messquellen in Container und VM geprüft (ef2b30e5)
- **plan**: Stand des Baus und Abweichungen vom Plan (fa9a7ddb)
- **plan**: Ergebnisse des ersten Tageslaufs von lcm-probe (ea024edb)
- **probe**: Paket lcm-probe mit eigenem Dienst in Makefile und Pipeline (8d4981f9)
- **reference**: Monitoring von Host und Datenbank, uPlot im Bestand (e7e9b155)
- **release**: Hinweise zu LCM 2.0 fassen alle Betas für die finale Version zusammen (31d8ec0e)
- **release**: Hinweise zu LCM 2.0 nennen das Monitoring mit lcm-probe (91438807)
- **release**: Text für LCM 2.0 im Update-Fenster (251b29a7)
- **release**: Text für LCM 2.0 nennt die Neuerungen und Korrekturen aus den Betas (03980db0)
- **renovate**: CI-Images, indirekte Go-Abhängigkeiten und Go-Toolchain erfassen (4d618c79)
- **restricted**: Dokumentation zum eingeschränkten Modus nachgezogen (cd8e0012)
- **ui**: Doku-Test rechnet mit der Weiterleitung auf die erste Seite (3d5e4477)
- **ui**: E2E-Suite auf der Cookie-Variante, neue Spec für beide Wege der Anmeldung (f95c96f9)
- **ui**: Katalog und Konzept auf die umgesetzten Meldungen (776fbfce)
- **ui**: Konzept für einheitliche Meldungen mit drei Ansätzen im Katalog (09822752)
- **ui**: Pins, Versionen, Paketquellen und Servereinstellungen; Parität nachgetragen (dd83f16c)
- **ui**: Regeln für Seiten, Dev-Ports per Umgebung einstellbar (1ba5f56f)
- **ui**: Reihenfolge der Karten unter Allgemein nachgezogen (ce01c971)
- **ui**: altes Svelte-Frontend entfernen (bded09bb)
- **ui**: leere Übersetzungsblöcke nach Zusammenführung entfernt (dfee1ca1)
- **ui**: speichere() wartet auf die letzte Meldung, wenn zwei Meldungen zugleich stehen (8adc686d)
- Altlasten aus dem Neubau entfernt (ac660e4b)
- Backend-Probleme aus Dashboard und Jobs (a3163649)
- Backend-Probleme aus Ereigniskanal und Befehlsvorschau (1f9fdbef)
- Backend-Probleme aus den Einstellungen System und Zugang (eef34401)
- Backend-Probleme aus der Gruppen-Seite (7aa71d3e)
- Backend-Probleme aus der Serverseite (1b3aaed9)
- Backend-Probleme und Korrekturen aus Linux-Benutzer und Protokoll (63111482)
- Browser-Anmeldung in zwei Varianten, REST-API nur noch mit X-API-Key (49ee3839)
- Eingabeprüfung und Audit-Befunde, Firewall-Fenster größer, Altformat der Portliste begrenzt (17fee130)
- Handbuch auf die neue Oberfläche gebracht (f5ae10d7)
- Härtungsvorschläge ohne Verbindung und Demo-Jobs als offene Backend-Punkte (50c42451)
- Merge branch 'feat/b-account' into feat/frontend-neubau (05653bde)
- Parität der Server-Sicherheit nachgetragen; Abstände und Feldbreiten der Sicherheitskarten (01641976)
- Parität des Serverdetails und Backend-Korrekturen für den LCM-Host (a3c279b9)
- Paritätsabgleich der übrigen Seiten mit dem alten Frontend (cb1bffd2)
- Screenshots der neuen Oberfläche (7365798d)
- Status je Lücke im Paritätsabgleich der übrigen Seiten (75f499c9)
- englische API-Referenz wird wirklich veröffentlicht (79d86486)
- gofmt (9e5ccbda)

## v1.48.1 - 2026-10-31

### 🐛 Bugfixes

- **deps**: update go-abhängigkeiten (minor/patch) (68a27ff7)

### 🔧 Sonstiges

- **deps**: update aquasec/trivy docker tag to v0.76.1 (d34ffb8e)
- **deps**: update dependency @axe-core/playwright to v4.14.0 (cc6436de)
- **deps**: update dependency vite to v8.3.5 (91e83701)
- **deps**: update module golang.org/x/net to v0.62.0 [security] (4bb0da29)

## v1.48.0 - 2026-10-31

### 🚀 Features

- **apt**: Kernel-Updates mitnehmen, Zurückgehaltenes benennen und nicht abwerten (4e356391)
- **apt-cache**: mehrere APT-Caches, Auswahl in Regel und Aktion, Funktionstest (4db5b56e)
- **crowdsec**: mehrere zentrale LAPIs mit Bezeichnung (adac88a5)
- **gruppen**: Regeln je Auslöser als Karten, umsortierbar; Server und Verwaltungs-User einklappbar (d680d8bd)
- **paket**: apt purge entfernt alles, was LCM angelegt hat (bcaa6c68)
- **regeln**: Ausführungsreihenfolge je Auslöser festlegbar (5df6fc87)
- **regeln**: DNS-Test-Regel mit eigenen Domains (1184db83)
- **regeln**: Rechte-Soll und ACL einrichten auch per Zeitplan (23e6edbc)
- **schedules**: Zeitfenster statt fester Startzeit (51a4f78d)
- **storage**: Protokolle komprimieren, Routine-Ausgaben kurz aufbewahren, Datenbank verdichten (c0bfb472)
- Festplatten-Diagramm, Linux-Benutzer-Anleitung, Docker-Regeln wie Watchtower (8af16890)

### 🐛 Bugfixes

- **abgleich**: gesetztes Server-Passwort bleibt bei Synchronisation erhalten (69f378d5)
- **apt**: Sperren abwarten, verwaiste Updates beenden, Ausgabe live streamen (3dd2d309)
- **cli**: credentials init nimmt die Paketpfade, nicht das Binary-Verzeichnis (548a80a8)
- **crypto**: Rohschlüssel mit Leerzeichen am Rand nicht mehr verwerfen (08e66c9c)
- **deps**: source-map-js auf 1.2.2 gegen GHSA-68fv-2mgg-jv7q (07c8adb9)
- **docker**: Scan für Docker 26 und 29, Container-Regel wählt veraltete Container (c00d47d5)
- **gruppen**: Regel-Dialog für Firewall-Regeln breit genug (19d726fc)
- **konsole**: Sitzung schließt nach exit in der Shell (83e46c85)
- **konsole**: Sitzungen enden wirklich, blockieren LCM nicht und sind sichtbar (a3e989cd)
- **mail**: Klartext-Anmeldung ohne STARTTLS, STARTTLS-Haken wirkt (7c1df3d0)
- **ssh**: Härtungs-Status beim Aktualisieren effektiv messen (78b07974)
- **ui**: Web-Konsole wächst nicht mehr über den Bildschirm hinaus (fe596785)

### ⚡ Performance

- **dashboard**: Ampeln gesammelt laden, zwischenspeichern und den letzten Job per Index finden (e47f24f5)

### 🔧 Sonstiges

- **deps**: Go 1.27.2 und golang.org/x/net v0.60.0 gegen HTTP/2-Lücken (1c51d19d)
- **deps**: Go- und npm-Abhängigkeiten aktualisieren (5cd7f080)
- **deps**: update aquasec/trivy docker tag to v0.75.0 (d016a742)
- **deps**: update dependency @playwright/test to v1.64.1 (3926e7df)
- **e2e**: LAPI-Aufräumen wartet, bis jede Zeile gelöscht ist (7b179fb8)
- **e2e**: Rechte-Soll ist auch am Zeitplan wählbar; Script-Prüfung greift wieder (cd615b68)
- **e2e**: ⓘ-Popover nur öffnen, wenn es zu ist (b52dce3d)
- **executor**: Begründung der globalen Lauf-Schranke berichtigt (dd4b272a)
- **openspec**: OpenSpec für spec-getriebene Entwicklung einführen (d703663a)
- **plan**: Arbeitsliste der Iteration 2026-10-17 (969ebef1)
- **plan**: Iteration 2026-10-17 abgeschlossen (d7f9a707)
- **plan**: Nachtrag 2026-10-17 umgesetzt (a3781a17)
- **plan**: Stand der Iteration festgehalten (8d962dfb)
- **renovate**: Sicherheitsupdates nach grüner Pipeline automatisch mergen (b44611ed)
- **renovate**: täglich, mit Go-Toolchain, Node und CI-Images (512e3a15)
- Go-Cache vom Runner statt über MinIO (2424b569)
- LCM läuft auf Runner-Paar A (73e63b10)

## v1.42.3 - 2026-09-23

### 🚀 Features

- **backup**: Reste abgebrochener Sicherungsläufe selbst wegräumen (7b86dbd6)
- **security**: Empfehlungen der Sicherheitsanalyse umgesetzt - Helper statt NOPASSWD:ALL, Rechte-Wächter, Eingabegrenzen (2859da5f)
- **security**: Schlüssel aus dem Datenverzeichnis holen - Credentials, kein jwt_secret, Empfänger-Backups (29cdf536)
- **ui**: Barrierefreiheit und Tastaturbedienung - Kontraste, Screenreader, Tastenkürzel mit Hilfe (89e1fe4e)
- **ui**: Warnung in der Browser-Konsole gegen Self-XSS (4ce6fca0)

### 🐛 Bugfixes

- **onboarding**: fehlendes sudo selbst nachinstallieren statt die Aufnahme abzubrechen (b34e78e7)
- **packaging**: Upgrade hebt die Einschränkung des LCM-Hosts nicht mehr auf (73d625ff)
- **security**: Sicherheitsanalyse Runde 1 - Sichtbereich, Proxy-Vertrauen, Re-Auth, Einmal-TOTP (abb21d57)
- **ui**: Tastenkürzel gelten nur in der angemeldeten Oberfläche (9e8ee0f9)
- **ui**: abgelaufene Sitzung nicht erst zum Server schicken (fba23c86)

### 🔧 Sonstiges

- **release**: Versionsableitung an die eigene Linie binden (33d7d381)
- versehentlich eingechecktes Binary "release" entfernen (7053cc37)

## v1.38.0 - 2026-09-08

### 🚀 Features

- **security**: Post-Quanten-Zustand der SSH-Verbindung erfassen und zeigen (8e5365af)

### 🔧 Sonstiges

- **deps**: Go 1.27.1, sqlite 1.58.0, landlock 0.10.0 (a048859f)

## v1.37.0 - 2026-09-07

### 🚀 Features

- **docs**: App-Seite "Was LCM auf dem Server ändert" samt Rückbau-Anleitung (2cf2e176)

### 🐛 Bugfixes

- **appdocs**: Auszeichnungen über den Zeilenumbruch hinweg erkennen (4856863f)

### 🔧 Sonstiges

- **release**: Anleitung im Release-Skript auf den tatsächlichen Weg bringen (3a161a9a)

## v1.36.0 - 2026-09-07

### 🚀 Features

- **console**: Konsole als Schaltfläche oben, je Server abschaltbar (0c7da281)
- **lcm**: Speicher-Überwachung, Hardware-Erkennung, Job-Warteschlange, Web-Terminal, Verschlüsselungs-Fix (d0c7db30)
- **servers**: Server umbenennen und den Hostname erfassen (b86f08f2)

### 🐛 Bugfixes

- **deps**: x/crypto auf v0.56.0 - zwei DoS-Lücken in ssh behoben (f965a9ef)
- **errors**: Substantive in den Fehlermeldungen großschreiben (19ad31b5)
- **testing**: MD-Reparatur wartet auf den Zielzustand, nicht auf ein Resync-Ende (3216ba27)

### 🔧 Sonstiges

- **storage**: Gegenprobe zur Speicher-Diagnose - behobene Defekte müssen verschwinden (1b188dd5)
- Go- und Node-Image auf feste Tags (8d8493c0)
- Kampagnen-Parameter an Links auf eigene Seiten (17e8875b)
- Prüfjobs nicht doppelt auf den Release-Branches laufen lassen (c252d69b)
- enterprise wieder mit vollem Testlauf (fdefb7d4)

## v1.34.2 - 2026-08-29

### 🐛 Bugfixes

- **ci**: pipeline-riegel kennt den neuen internen projektpfad (009b7892)

### ♻️ Refactoring

- **repo**: oeffentlicher spiegel heisst jetzt techeve/lcm (41d69c28)

### 🔧 Sonstiges

- **logo**: neutrale wortmarke als fallback fuer gitlab und docker hub (7349007f)

## v1.34.1 - 2026-08-29

### 🔧 Sonstiges

- **readme**: live-demo im kopfbereich (en/de) (f445dcfd)

## v1.34.0 - 2026-08-29

### 🚀 Features

- **groups**: verwaltungs-user in der oberflaeche zuweisen (8e3f02c7)

### 🐛 Bugfixes

- **demo**: demo-manager der gruppe produktion zuweisen (7eac41ef)

### 🔧 Sonstiges

- **readme**: logo im kopfbereich, social-preview fuers repo (fc66f638)

## v1.33.0 - 2026-08-27

### 🚀 Features

- **demo**: oeffentlicher demo-modus --demo-public mit echter simulation (2b684222)

### ♻️ Refactoring

- **demo**: login-integration der demo-zugaenge wieder entfernt (add4417f)

### 🔧 Sonstiges

- **readme**: englisches README als Standard, deutsche Fassung daneben (d422fc6b)

## v1.32.0 - 2026-08-26

### 🚀 Features

- **release**: Betas gehen im Community-Finale auf (3a686e2f)
- **release**: Release-Pakete auch am Spiegel und auf GitHub (a6c81b0f)

### 🐛 Bugfixes

- **ci**: Mirror-Anstoß in release:public ist verzeihend (28d3e4ba)
- **ci**: release:public läuft in busybox-sh, nicht bash (87c0d2ca)
- **release**: Release-Vorbereitungs-Commits sind keine Changelog-Einträge (37a44c32)

### 🔧 Sonstiges

- **docker**: READMEs für die Docker-Hub-Repos, HTTPS-Korrektur (d9b32f6b)
- Repo-Links auf den öffentlichen Spiegel, GitHub ergänzt, SSH-2FA dokumentiert (6491262b)
- v1.30.8 - Version & Changelog vorbereitet (0120aa3f)

## v1.30.8 - 2026-08-26

### 🔧 Sonstiges

- **images**: Releases zusätzlich nach Docker Hub veröffentlichen (bea08b2d)
- **install**: Docker Hub als empfohlener Container-Weg (DE und EN) (f3e4ed3e)
- **mirror**: Pipelines nur im privaten Repo, GitHub-Issues in den Briefkasten (6263f024)
- v1.30.8-beta.1 - Version & Changelog vorbereitet (e2e54143)

## v1.30.8-beta.1 - 2026-08-26

### 🔧 Sonstiges

- **mirror**: Pipelines nur im privaten Repo, GitHub-Issues in den Briefkasten (6263f024)

## v1.30.7-beta.1 - 2026-08-25

### 🐛 Bugfixes

- **ci**: Gegenprobe des Enterprise-Deploys kann grün werden (ae878744)
- **release**: develop leitet keine finale Version mehr ab (21768050)

### 🔧 Sonstiges

- **mirror**: öffentlicher Spiegel als Schnappschuss statt Commit-Graph (a6a07dc2)

## v1.30.6 - 2026-08-25

### 🔧 Sonstiges

- v1.12.1 — Community-Stand in den Enterprise-Kanal übernehmen (cc5c2a58)
- v1.12.3 — Community-Stand in den Enterprise-Kanal übernehmen (544fdd70)
- v1.12.5 — Community-Stand in den Enterprise-Kanal übernehmen (4eb37ee4)
- v1.16.1 — Version & Changelog vorbereitet (f8e9e2f9)
- v1.30.5 - Version & Changelog vorbereitet (d177b50d)

## v1.30.5 - 2026-08-25

### 🔧 Sonstiges

- **repo**: Docker unter docker/, Changelog gebündelt, Artefakte raus (008e2207)
- **repo**: Gedanken- und Halbgeviertstriche durch normale Bindestriche (12ac6e11)
- v1.30.4 — Version & Changelog vorbereitet (b9af6e63)
- v1.30.5-beta.1 - Version & Changelog vorbereitet (2e4e91b1)

## v1.30.5-beta.1 - 2026-08-25

### 🔧 Sonstiges

- **repo**: Docker unter docker/, Changelog gebündelt, Artefakte raus (008e2207)
- **repo**: Gedanken- und Halbgeviertstriche durch normale Bindestriche (12ac6e11)

## v1.30.4 - 2026-08-25

### 🚀 Features

- **catalog**: Regelbausteine und Anwendungen zweisprachig (2b91c521)
- **rhel**: Red Hat als Client vollwertig unterstützen (445ecf32)
- **apps**: Reiter „Anwendungen" für Software neben der Paketverwaltung (3a8fc853)
- **ui**: Tabellen blättern, Pakete sortieren, lange Karten zuklappen (964e7389)
- **agent**: lcm-agent auch als RPM, APK und Arch-Paket (d571efa7)
- **kernel**: alte Kernel samt Begleitpaketen entfernen (55ba3264)
- **packages**: Snaps aktualisieren und entfernen (9b704f6d)
- **profiles**: Berechtigungsprofile lassen sich kopieren (68c18d4f)
- **profiles**: Berechtigungsprofile und Regelbausteine als Reiter der Linux-Benutzer-Seite (f09d77b8)
- **profiles**: Katalog von 67 mitgelieferten Regelbausteinen (554d31b2)
- **profiles**: Regelbausteine tragen Verzeichnisrechte und einen Zielbenutzer (cd8a0b46)
- **repos**: https-Umstellung der Paketquellen rückgängig machen (7295f679)
- **rules**: Regeltyp „Neustart bei Bedarf" (c911cd51)
- **system**: LCM spielt sein eigenes Paket auf Knopfdruck ein (c2d89701)
- **docker**: Trivy als eigener Container, damit der CVE-Scan auch dort laeuft (3fee3be3)
- **docker**: Runtime-Image auf scratch, und der Container weiss, wo er ist (d5bee43e)
- **docker**: Betriebsart erkennen und sich selbst pruefen koennen (45d756fc)
- **docker**: Server im Klartext und drei Sichten statt einer Tabelle (59641af7)
- **groups**: Vorrang entscheidet bei konkurrierenden Grundsatz-Regeln (e85a4d37)
- **profiles**: Berechtigungsprofile fuer Linux-Benutzer (0b1c99e8)
- **profiles**: Kontotyp „nur Dateizugriff" und Wirkung im eingeschraenkten Modus (5359bf0e)
- **profiles**: Profile zuweisen und auf den Servern anwenden (d457ca89)
- **profiles**: Regelbausteine als Vorlagen fuer Berechtigungsprofile (3120cde4)
- **profiles**: Standardverzeichnisse gesammelt abschotten (c8800105)
- **profiles**: Verzeichnisrechte ueber POSIX-ACLs (18fd24fa)
- **profiles**: Verzeichnisse abschotten und Rechte-Soll gegen Drift (acaf7e00)
- **security**: CVE-Quelle je Server sichtbar, filterbar, ungenutzte Images ausgenommen (521c038b)
- **security**: Frühwarnung auf Knopfdruck, mit Zustand und Filter (88b1254c)
- **security**: Trefferquote beider Zwischenspeicher sichtbar (7cbb3583)
- **alerts**: Alarm auf neue Frühwarn-Befunde (527433e5)
- **security**: Ausnutzungs-Signal der EUVD (Etappe C) (42914f87)
- **security**: Frühwarnung fragt alle 15 Minuten ab (opt-in) (5232d6d0)
- **security**: Frühwarnung - Datenmodell und OSV-Anbindung (f4102efa)
- **security**: Trivy-Datenbank aktualisiert sich selbst alle 6 Stunden (22cf2054)
- **security**: lokale OSV-Kopie - nichts verlaesst das Haus (Etappe C) (1285716d)
- **ui**: Frühwarn-Ansicht mit Update- und Einfrier-Aktion (84b5d8fe)
- **alerts**: Gruppen-Auswahl mit Suche und Pillen (1138db8e)
- **security**: Sandbox des CVE-Scanners nachrüsten (80940279)
- **alerts**: Alarmregeln gelten für mehrere Servergruppen (3543855b)
- **groups**: Zeitplan-Baukasten und Regeltyp „Paketliste aktualisieren" (15eb6d77)
- **users**: Linux-Benutzer automatisch abgleichen, mit Rückstand (f5cd4e6b)
- **docs**: mitgelieferte Anwender-Doku unter /doku (77d14662)
- **server**: Benutzer-Tab um Sync, serverweite Sperre und Login-Historie (76fd7966)
- **security**: CVE-Scanner läuft in einer Sandbox (6c8daa74)
- **onboarding**: aufklappbare Anleitung „Root-SSH öffnen" im Join-Wizard (2281210c)
- **server**: Benutzer-Übersicht je Server und SSH-2FA-Option (3d34bfa9)
- **repo-server**: lcm-channel-verify - prüfen, ob ein Kanal wirklich ausliefert (865da35c)
- **docker**: Docker-Updates sperren und Container-CVEs pro Server ausblenden (b05a838a)
- **subscription**: Beta-Paketkanal direkt in der Oberfläche wählbar (c8d26470)
- **subscription,repo**: Kanäle kennzeichnen und LCM per Vorrang-Regel binden (e849e9c0)
- **backup**: schwache Backup-Passphrasen abweisen (5aae08d9)
- **privacy**: Server-Zuordnung und Benutzerfelder at rest tokenisieren (4bc9f5b7)
- **restricted**: veralteten LCM-Helper erkennen und ausweisen (df95ece9)
- **subscription**: Server-Kontingent des Vertrags anzeigen - Hinweis statt Sperre (3b8710e5)

### 🐛 Bugfixes

- **health**: Lebenszeichen hängt nicht mehr am Datenbank-Ping (af0a8f13)
- **profiles**: Klonen nimmt dem Original nicht mehr die Regeln (edda94b3)
- **update**: Beta-Updates werden wieder erkannt, und vorher wird gesichert (4afe9e30)
- **i18n**: fehlenden Schlüssel ergänzen und beide Kataloge absichern (64f6ba11)
- **agent**: OpenRC startet den Agent nach einem Absturz wieder (fa2ddd6a)
- **agent**: Paket auf Arch installierbar, Alpine bekommt einen Dienst (8d3733c7)
- **kernel**: Kernel-Inventar nach jeder Paket-Aktion nachziehen (524c133a)
- **e2e**: Docker-Schalter-Test stellt seine Ausgangslage her, statt sie vorauszusetzen (64c0edab)
- **e2e**: Einstieg meldet sich an, wenn die vorbereitete Sitzung fehlt (baca82f9)
- **profiles**: die drei Befunde aus dem Langzeittest (be49c0e2)
- **ci**: Image-Push scheiterte an den Attestationen von buildx (f9586b4c)
- **frontend**: Pfad-Deep-Links beim App-Start in Hash-Routen uebersetzen (6c34ab43)
- **build**: Go-Untergrenze gehoert ins Repository, nicht ins CI-Image (31b212d8)
- **profiles**: Profilwechsel loeste die alte Gruppe auf BusyBox nicht (08b6f74a)
- **storage**: Update einer Bestandsdatenbank scheiterte am Tabellen-Neuaufbau (9626a7ab)
- **alerts**: Selbstbeobachtung haengt nicht mehr an einem Servereintrag (8c11b346)
- **demo**: Demo-Benutzer standen ohne Berechtigungsprofil da (806bfcaf)
- **packages**: Update-Pfade frischten die Paketliste unterschiedlich auf (bcb188cd)
- **profiles**: Distributions-Durchsicht - Drift rechnete dezimal, Dienstprobe brauchte systemd (5d8c29b6)
- **profiles**: die neuen Funktionen waren in der Oberflaeche nicht erreichbar (488f1960)
- **security**: Abschottung des Scanners war ohne Servereintrag unsichtbar (f8be6a3c)
- **security**: Spiegellauf und Durchgang melden ihr Ergebnis (fdab9a50)
- **settings**: Fehleingaben ergeben 400 mit Grund statt „interner Serverfehler" (29e28421)
- **settings**: eigene Seite „Sicherheit" - der Hinweis lief ins Leere (95e9db8f)
- **ui**: Frühwarn-Tabelle - Aktionen nebeneinander, Seitennavigation (b912e3b8)
- **ui**: Sicherheits-Karten einklappbar, SSH-2FA erst nach der Einrichtung (bf845760)
- **ui**: nach einem Neubau blieb die alte Oberflaeche stehen (5a2f72a1)
- **security**: CVE-Scan lädt die Datenbank nicht mehr mitten im Scan nach (75bb030b)
- **security**: Frühwarnung fand online ueberhaupt nichts (769096cb)
- **security**: Schwere der Befunde wird tatsaechlich ermittelt (8eae2a1a)
- **settings**: Seite „Allgemein" laesst sich wieder speichern (a78eabc5)
- **server**: Anmeldungen des LCM-Zugangsbenutzers sichtbar machen (597b6261)
- **ui**: deaktivierte Konten treten im Dark Mode zurück (76bf4b5c)
- **server**: „zuletzt angemeldet" auch ohne lastlog (ab95e7c0)
- **ui**: Statusbefunde und Sitzungsmeldung auch auf Englisch (18f8345a)
- **security**: SSH-2FA-Aussperr-Probe über den Lese-Slot (5d8dd3fb)
- **server**: sshd-Konfiguration greift auch bei socket-aktiviertem Dauer-Daemon (9734794a)
- **packaging**: Gegenprobe scheitert nicht mehr am pipefail-EPIPE (9fe3befa)
- **release**: Auslieferung nachweisen und den Agent aus dem Enterprise-Kanal halten (923df743)
- **ci**: Release nicht mehr an SIGPIPE bei der Tag-Suche scheitern lassen (08e618d6)
- **reboot,ui**: Rückkehr nach Neustart überwachen, Oberfläche nach Update wirklich neu laden (be51aabd)
- **ssh**: falsches Passwort nicht mehr als gehärteten Server melden (095974e6)
- **ssh**: vorrangige PermitRootLogin-Zeile selbst stilllegen und beim Freigeben zurücknehmen (0c1d737f)
- **update**: Selbst-Update sauber abschließen und die Oberfläche nachziehen (38f7f656)
- **update,status,ssh**: Kanal der Update-Prüfung, gewichtete CVEs erklären, Root-Sperre nachweisen (302f1ee3)
- **firewall**: Bemerkung speichern, Bind-/Zieladresse entfernen (7a6489d2)
- **scheduler**: Update-Prüfung lässt sich wieder auslösen (b000c919)
- **subscription,repos**: Community-Quelle beim Enterprise-Wechsel wirklich stilllegen (3a8757ee)
- **ssh,firewall**: Portwechsel am Generator ausrichten, Bemerkung auch in nftables (3dbef8d8)
- **ssh,firewall**: Portwechsel auf socket-aktiviertem sshd, Quellen für SSH, Bemerkungen, Port-Abfrage (a994594d)
- **backup**: Backup und Restore streamen statt die Datenbank in den RAM zu legen (71c28b4b)
- **packaging**: config.json für den Dienst beschreibbar machen (861aa609)
- **restore**: Entpack-Grenze für hochgeladene Archive wieder ziehen (89506298)
- **restore**: schreibgeschützte config.json legt LCM nicht mehr lahm (78e7e7ff)
- **settings**: Zeit & NTP speichert wieder (8faf7537)
- **ci**: E2E-Läufe serialisieren und in der CI wiederholen (6281ad3c)
- **ci**: finale Versionen erst auf community releasen (7b755569)
- **deep-scan**: im eingeschränkten Modus wirklich prüfen statt "sauber" zu melden (68989de5)
- **deps**: nanoid auf 3.3.17 heben (npm-audit-Gate) (642b657e)
- **e2e**: Assertion-Timeouts an langsamen CI-Runner anpassen (31259bcd)
- **ssh**: Root-Login-Sperre nicht mehr durch ein fehlendes Feld aufheben (52bf52a2)
- **ssh**: socket-aktivierten sshd nicht mehr zerlegen (Debian 13) (676cfdd8)

### ⚡ Performance

- **ci**: Cross-Build bekommt einen eigenen Cache-Schluessel (e582e67f)
- **ci**: e2e nutzt das Playwright-Image statt Browser nachzuladen (ead558aa)
- **ci**: nur noch cache-fuellende Jobs schreiben den Cache zurueck (d794a00f)
- **e2e**: Sitzung einmal je Worker, eine Instanz je Worker (da1567b1)
- **security**: CVE-Scan wiederholt identische Paketbestaende nicht mehr (364b080d)

### ♻️ Refactoring

- **blocks**: Parameternamen der Regelbausteine auf Englisch (ff9a801f)
- Variablennamen durchgehend auf Englisch (60ed350b)
- **trivy**: Naht zwischen „was Trivy tut" und „wie es ausgefuehrt wird" (2219aecf)
- **deps**: QR-Code und Log-Rotation selbst statt als Fremdpaket (aab12753)

### 🔧 Sonstiges

- **api**: die 52 fehlenden Endpunkte nachtragen und den Stand absichern (beabdbc8)
- Planungs- und Assistenten-Dateien aus dem Repo nehmen (2ca91f4d)
- englische Doku auf den Stand der deutschen bringen (1069f774)
- veraltete Aussagen im README richtigstellen (4dcba037)
- **remote**: Agent hinter einem Reverse-Proxy einrichten (a1099064)
- **ci**: Sidecar traegt die Trivy-Version statt der von LCM (357f5b33)
- **ci-release**: Branch-Modell auf beta/community/enterprise nachziehen (1d375d9e)
- **deps**: sqlite ist durch upgradecheck eine direkte Abhaengigkeit (51b76283)
- **upgrade**: Upgrade-Test von 1.11.0 auf den Pruefstand (1e79335c)
- v1.26.0-beta.1 - Version & Changelog vorbereitet (fa74881d)
- **images**: Container-Images fuer amd64 und arm64 bauen und veroeffentlichen (ae6fb5d3)
- **e2e**: Port umstellbar, damit zwei Arbeitsbaeume parallel testen koennen (e7e61cde)
- **router**: Zeitlimit der Testanfragen haelt Lastspitzen aus (cf9e72d5)
- Release-Zug ohne Versions-Bump scheitert jetzt im Merge Request (0026e687)
- v1.23.0-beta.2 - Version & Changelog vorbereitet (6237ac9e)
- **sshx**: Fake-Dialer haelt paralleler Ausfuehrung stand (5ca7cf5c)
- **app**: Anleitungen für Agent, RouterOS und Synology DSM (c3735f71)
- **app**: Anleitung „Zwei-Faktor-Anmeldung für SSH einrichten" (0d9280db)
- **ci**: npm-Pakete ohne postinstall-Skripte installieren (c4fff4e9)
- **deps**: Abhängigkeiten aktualisieren (c0a723bf)
- **alerts**: Webhook-Ziel im eigenen Netz braucht eine vertraute CA (67b67eba)
- MRs aus community nach enterprise zulassen (df8010b3)
- **release**: Doku- und Wartungs-Commits lösen kein Release aus (b1c9bc6f)
- **release**: festhalten, dass die Vorabversion die Zielnummer trägt (71ba9212)
- **release**: Schlusshinweis auf beta nach Versionsform unterscheiden (1cadfa46)
- Verhaltensänderungen der letzten Fixes nachziehen (e051874c)
- **ui**: Seitennavigation unter allen Tabellen vereinheitlichen (52adf918)
- Open Source unter AGPL-3.0 - Lizenz, CLA und Beitrag-Workflow (8eadb3b2)
- Pipelines auf das Branch-/Kanal-Modell umstellen (486fed0c)
- interne Entwicklungs-Artefakte (dev-docs) aus dem Repo auslagern (5b426477)
- interne Entwicklungs-Artefakte (dev-docs) aus dem Repo auslagern (728dbc17)

## v1.11.0 - 2026-08-07

### 🚀 Features

- **backup**: feste Backup-Uhrzeit und Alarm bei ueberfaelligem Backup (R2-034, R2-028) (a991255b)
- **deep-scan**: jeden Lauf als datierten Bericht ablegen und den Fortschritt ausweisen (0e381777)
- **dsm**: Synology DSM als API-Geraetetyp ueberwachen (e92bc845)
- **kernel**: laufenden Kernel und installierte Kernel-Fassungen ausweisen (1352b0d8)
- **security**: Stand der CVE-Datenbank sichtbar machen und nachladbar (998b37c7)
- **security-tools**: installierte Werkzeuge verwalten (Backend + API) (23eac57c)
- **security-tools,packages,ui**: Werkzeuge bedienen, Paket-Pins, ehrliches Feedback (d220bef5)
- **self-register**: den LCM-Host automatisch als Server aufnehmen (2e5947f4)
- **subscription**: Enterprise-Paketkanal in LCM verwalten (fb9db3db)
- **time**: Zeitzone, Zeitabgleich und NTP verwalten (debe228f)
- **packaging**: Community- und Enterprise-Paketkanal fuer das apt-Repository (3190d139)
- **robustness**: Panic-Schutz, Selbstueberwachung und kontrollierter Selbstneustart (706c26aa)

### 🐛 Bugfixes

- **alerts,mail**: Versand entkoppeln und SMTP-Standardkopfzeilen setzen (R2-033, R2-031) (a3a3d881)
- **api**: Schreibendpunkte lehnen ab, statt Eingaben still zu verwerfen (086ce942)
- **api**: praezise Meldungen, zweistufige Key-Loeschung, globale Regel-Sicht (R2-032/053/074/085) (4eee4b87)
- **cve**: Trivy-Fehler verstaendlich melden statt Stacktrace in der Ampel (R2-005) (d602dc8e)
- **cve**: unerreichbare Server nicht mit frischer Scan-Zeit bewerten (R2-017) (cfffafb3)
- **firewall**: Allowlist-Menue in den Top-Layer heben (42dbe33c)
- **firewall**: Portliste verschwindet mit der Firewall, nicht erst mit dem Werkzeug (7f63eb48)
- **log**: abgewiesene Anmeldungen im Access-Log unterscheidbar machen (R2-049) (8f55fe57)
- **monitoring**: Offline-Kennzeichen fuer jeden ausgefallenen Server (31e3f1f9)
- **monitoring**: Unerreichbarkeit loggen, listening_packages einheitlich (R2-018, R2-084) (c9d468c2)
- **ops**: Betrieb ehrlich melden - Backup, Jobs, Alarme, Audit-Trail (b8c7b02d)
- **packages**: Paketquellen, Sicherheits-Tools und Befunde ehrlich ausweisen (ac3f09ef)
- **privileges**: eingeschraenkten Modus auf allen Distributionen tragfaehig machen (e6267950)
- **remote**: Zeit-Aktionen fuer Agent-Server freigeben, RestrictSudo sperren (bb615c4a)
- **rules**: Grundsatz-Regeln brauchen einen Soll-Zustand und melden ihre Eingriffe (R2-082, R2-087) (5af25a74)
- **scan**: DNS-Befund und Kernel-Bestand in JEDEM Scan-Weg erheben (66b83184)
- **security**: Ampel auf Behebbares stuetzen, Firewall-Freigaben nie fail-open (c6799d97)
- **ssh**: Haertung nur melden, wenn sie nachweislich wirkt (b88c1e7e)
- **users**: Alpine-Kontoanlage auf gesperrtes Passwort und 700er-Home normalisieren (R2-046) (45e499f8)
- **users**: Benutzer sperren, Zugaenge wirklich entziehen, Rechtevergabe protokollieren (bf181904)
- **users**: Reconnect-Zweck klarstellen, Token-Hygiene, Doku ans Verhalten (R2-010, R2-047, R2-045) (711a438a)

### ♻️ Refactoring

- **i18n**: Installer-, Dienst- und Journal-Ausgaben auf Englisch mit Deutsch bei deutschem System (1cbc5b33)

### 🔧 Sonstiges

- **install**: curl- und gnupg-Voraussetzung fuer Minimal-Images nennen (R2-001, R2-002) (eff8de36)
- **openapi**: fehlende Endpunkte nachtragen - vollstaendige Routen-Abdeckung (7c76e58f)

## v1.9.1 - 2026-07-27

### 🚀 Features

- **agent**: lcm-agent Binary - enroll, run, uninstall (b53028f7)
- **allowlists,crowdsec,firewall**: Zentrale IP-Allowlists + CrowdSec-LAPI auf dem LCM-Host (6ad60d49)
- **firewall,security,dns,deep-scan,apt-cache**: Multi-Backend-Firewall, Sicherheit-Tools, DNS, Deep Scan, APT-Cache-Seite, Kernel-Filter (6ca42f38)
- **frontend**: RouterOS/MCP-Oberflächen, Passwort-Stärkeanzeige, APT-Cache-Übersicht, Sicherheits-UI (b9975179)
- **remote**: /mqtt-WebSocket-Route im HTTPS-Listener + IP-Allowlist-Ausnahme (6033af33)
- **remote**: Agent-Enrollment - Token-Erzeugung und HTTP-Endpunkte (c7cc3e69)
- **remote**: Agent-Transport im Verbindungs-Dispatch + SSH-Feature-Gating (a767a7f9)
- **remote**: Transport- und Agent-Felder am Server-Modell + MQTT-Abhängigkeiten (6433560d)
- **remote**: eingebetteter MQTT-Broker mit Agent-Auth, ACL und RPC-Hub (ec3bacc3)
- **routeros,mcp,packages,backups,security**: RouterOS-Geräte, MCP-Schnittstelle, Autoremove, Backup-/APT-Cache-Härtung, Sicherheits-Audit (a98e149c)
- **ui**: Agent-Modus im Join-Wizard, Badges, Gating + Tests (5cf63327)
- **ui**: Agent-Onboarding als 3-Schritt-Anleitung (Repo → Installation → Dienst) (05c6310a)

### 🐛 Bugfixes

- **dns,ports,crowdsec**: DNS-Check im Hardware-Scan, LCM-Portumzug (9310/9320/9330), CrowdSec-LAPI-Monitoring (53e259d2)
- **frontend**: postcss auf 8.5.23 anheben (GHSA-r28c-9q8g-f849) (611db53f)
- **remote**: Agent-Kommandos robuster - Erst-Scan-Race und Disconnect-Haenger (e00966ff)

### 🔧 Sonstiges

- **agent**: lcm-agent-Paket, CI-Jobs und Binary-Download vom Server (e91f2187)
- RouterOS/MCP/Remote-Guides ergänzen, Sicherheit/Backups/APT-Cache/OpenAPI aktualisieren (83f5242b)

## v1.8.0 - 2026-07-23

### 🚀 Features

- **packages,repos**: Voll-Support pacman/apk + Paketquellen-Katalog je Paketverwaltung (a86b75f7)
- **alerts,docs**: Hinweis auf stumme Alarmregeln, Doku-Fußnote zu Kompression (df4a52b0)
- **security**: Docker-Ports an der Firewall benennen und für die CVE-Bewertung werten (a6db313b)
- **alerts**: Alarmtyp "APT-Cache nicht erreichbar" (989f0c2e)
- **build**: Commit-Kennung im Binary - welcher Code läuft, ist jetzt belegbar (94d17cb3)
- **i18n**: Texte für Login-Eskalation, APT-Cache, Alarmtyp und Dev-Build-Marker (7f94672c)
- **rbac**: Manager-Zuweisung ergänzen, API-Fehlermeldungen schärfen (e61eacac)
- **server**: APT-Cache-Seite mit Transfer-Statistiken und erweiterten Einstellungen (ce92eaea)
- **server**: passwortloses "login root" als Eskalationsweg beim Onboarding (72511ee9)
- **system**: Update-Prüfung über das eigene apt-Repository statt GitLab (aa8db62f)

### 🐛 Bugfixes

- **ci**: gofmt-Prüfung auf eigene Quellen begrenzen, x/text-Lücke schließen (15696ffb)
- **demo**: Paketbestand für alle Demo-Server hinterlegen (38c85bdc)
- **diag**: Debug-Logging der SSH-Strecke, Ursachen in Fehlermeldungen, CVE-Meldung mit Bezug (39a27662)
- **provisioning,docs**: provisionierte Konten nutzbar machen, Doku an die Wirklichkeit angleichen (d58a4392)
- **security**: SSH-Härtung, Firewall und Proxmox-Erkennung melden nur noch belegte Ergebnisse (dfde8c02)
- **server**: Onboarding scheitert sichtbar, statt unverwaltbare Server als gesund aufzunehmen (87eff384)
- **status**: Server ohne Bestandsaufnahme und ohne CVE-Bewertung nie mehr als gesund führen (7ec0c105)

### 🔧 Sonstiges

- **security**: Reichweite des eingeschränkten Modus ehrlich benennen (6e4676d4)
- OpenAPI-Spezifikation auf den aktuellen Routenstand bringen (88fce5f4)
- REST-API-Referenz + OpenAPI-Spezifikation aus dem Quellcode (1939e0af)
- Screenshots und Beispiele in Guides ergänzen (DE+EN) (c26839bd)
- Sidebar chronologisch sortieren statt alphabetisch (6fd2f37f)
- gofmt-Formatierung in drei Dateien nachziehen (f01e88b3)

## v1.5.0 - 2026-07-19

### 🚀 Features

- **server**: Eingeschränkter Modus deckt alle Kernfunktionen ab - validierender lcm-helper (94c7836c)
- **status**: OK-Gründe, Docker-CVE-Relevanz je Container und Alle-Images-Pull (1f676e32)
- **ui**: Status-Popover bei OK, CVE-Relevanz-Toggle, Pull-All, Restricted-UI und Offline-Pille (5c7ea147)
- **server**: LCM-Host richtet Trivy/apt-cacher-ng nach Installation selbst ein (8afa4389)
- **repos**: TechEve-Paketrepository in den Katalog aufnehmen (91bd3a8e)
- **server**: LCM-Host-Einrichtung, Duplikat-Host-Erkennung und LCM-Logo (be73f257)
- **packages**: Paketnamen-Suche im Pakete-Tab (c4e7a9c3)
- **Festplatten**: Erkennung aller eingehängten Volumes (durchgereichte Dateisysteme) mit Belegungsbalken und Verlaufs-Tooltip; Speicherangaben in binären Einheiten (MiB/GiB/TiB); das Root-Volume bleibt maßgeblich für Ampel und Prognose
- **Sicherheit**: "Alle VMs aktualisieren" auf der Security-Seite (Sammel-Lauf mit Fortschrittsanzeige) sowie ein Filter zum Ausblenden von Docker-CVEs
- **Verfügbarkeit**: pro Server "Nichterreichbarkeit unkritisch" mit Kulanzfrist (Standard 28 Tage) - offline gegangene Server behalten ihren Status und werden im Dashboard nur ausgegraut
- **Server-Aktionen**: Neustart und nachträgliches Einschränken der LCM-Rechte (jeweils mit Bestätigung); Aktionen-Dropdown auf der Detailseite
- **UI**: Emoji durchgängig durch theme-adaptive SVG-Icons ersetzt
- **docker**: ungenutzte Images aktualisieren + CVE-Rescan nach Updates (5acc4025)
- **monitoring**: Status "Sehr gut", gewichtete CVEs und Neustart-Erkennung (16a1812a)
- **onboarding**: SSH-Key-Anleitung und automatische su-Root-Erkennung (7fd4e535)
- **server**: per-VM SSH-Schutz und Einstellungs-Modal (97a9e068)
- **ui**: LCM-Logo - Marke, Favicon und Wortmarke in der Navbar (f9978a58)

### 🐛 Bugfixes

- **ui**: LCM-Host-Logo ohne weißen Kreis und etwas größer darstellen (254911d5)
- **web**: index.html mit no-cache ausliefern (Updates kamen nicht an) (19a633ac)
- **monitoring**: Betriebssystem am oder weniger als einen Monat vor End-of-Life setzt den Server auf rot/kritisch
- **update-check**: LCM-Selbst-Update-Prüfung fest im Kern verankert (alle 3 Stunden, keine Einstellungsoption mehr)
- **onboarding**: SSH-Schlüssel unter Windows als Standardschlüssel einrichtbar (Verbindung ohne -i)

### 📖 Dokumentation

- Doku auf reines Markdown umgestellt (Astro-Gerüst aus dem Repo entfernt, CI-Build/-Deploy über das zentrale Builder-Image) und um die neuen Funktionen ergänzt (DE + EN)

### 🔧 Sonstiges

- Seite „Status-Berechnung" (DE+EN) + CVE-Gewichtung in den Guides aktualisiert (2fbdb93e)
- apt-Repo-Installation, Hero-Logo, Changelog-Seite und Repository-Link (a617cc90)
- überflüssige benutzerdefinierte 404-Seiten entfernen (81eda32a)
- Header-Logo und benutzerdefinierte 404-Seite ergänzen (de3bd592)

## v1.0.2-beta.1 - 2026-07-16

### 🚀 Features

- **i18n**: Dashboard, Sicherheit, Docker, 404, StatusBadge & Formathelfer zweisprachig (83f9fa60)
- **i18n**: Jobs, SSH-Protokolle, Reconnect-Wizard, Passwort-/Modal-Komponenten (373e0a68)
- **i18n**: Mein Konto, Server-Onboarding, Aktivierungsseiten zweisprachig (75230c95)
- **i18n**: Server-Detailansicht vollständig zweisprachig + locale-abhängiges Zahlenformat (5f54e486)
- **i18n**: Servergruppen & Linux-Benutzer zweisprachig (inkl. Modals & Meldungen) (070831dd)
- **i18n**: Settings Allgemein zweisprachig - i18n-Abdeckung der UI abgeschlossen (2dd430db)
- **i18n**: Settings Backups, Benachrichtigungen & Alarme zweisprachig (a3410dbb)
- **i18n**: Settings Benutzer & Repositories zweisprachig (a8db3d93)
- **i18n**: Settings-Navigation, Schedules, API-Keys, Custom-Aktionen zweisprachig (5b7a67b2)
- **i18n**: Sprachumschalter (DE/EN) mit Flaggen + i18n-Fundament (8de93b48)
- **logging**: persistente, rotierende Logdatei + Dienst-Lifecycle-Marker (0c1a9590)
- **onboarding**: eingeschränkter Service-User (sudo-Whitelist statt Voll-Root) (f4bca427)
- **ui**: Impressum-Daten eingetragen + Popover als kleines Fenster (48a4d3c4)
- **ui**: Info-Fenster zentriert als Modal (Backdrop, größer, 'Info'-Titel) (0594768e)
- **ui**: Log-Retention 7 Tage; Farbmodus & Sprache als je eine durchschaltende Icon-Schaltfläche (1d6359ee)
- **ui**: Navbar-Farbmodus als Icons neben Konto-Pille, Emojis raus, Impressum-Feinschliff (116918f6)
- **ui**: Update-Prüfung mit Banner, Footer-Copyright & Impressum-Popover (bd922702)
- **docker**: Button 'Ungenutzte Images aufräumen' (prune) je Server (82dcfeba)

### 🐛 Bugfixes

- **jobs**: Server-Sperre robust - Startup-Recovery, Watchdog, manueller Abbruch, Verbindungs-Limit, parallele Gruppen-Läufe (063807f6)
- **cve**: CVE-Bewertung nach Paket-Updates automatisch neu erstellen (b5c36795)
- **onboarding**: Server mit sudo-Benutzer (ohne Root-SSH) anbinden (0be986f7)
- **security**: CVE-Tabellen paginieren (50/Seite, Gesamtzahl, Navigation) (5a4ae38a)
- Backups löschbar, Session-Dauer einstellbar, deb822-Repos erkannt (7b55ca64)

### 🔧 Sonstiges

- Build-Nummer auf 96 erhöhen (43936335)
- Changelog für v1.0.0-beta.1 nachtragen (5028e272)
- Changelog vor dem Merge auf develop vorbereiten statt danach zurückschreiben (568fbf48)

## v1.0.0-beta.1 - 2026-07-12

### 💥 Breaking Changes

- **db**: UUID-Primärschlüssel für Protokoll-/Bestandstabellen (v0.2.0) (180345e3)
- **demo**: demo-modus mit testdaten, tutorial-rückbau, e2e für LCM-ui (ff6ecec2)

### 🚀 Features

- **alerts**: add alert rules, history, and evaluation engine (bad9cbc3)
- **apt-cache**: apt-cacher-ng-anbindung in den einstellungen mit erreichbarkeits-check (a58f1ce4)
- **apt-cache**: gruppen-regel apt-proxy (geplant + grundsatz), anleitung, v0.9.0 (54e379d0)
- **apt-cache**: server-aktion "APT-Cache verwenden" mit funktionstest und rollback (1a8d58ed)
- **audit**: lückenlose ssh-protokollierung, verknüpft mit server & job (494bed9a)
- **backup**: Frontend - Historie mit Download/Rollback + Upload-Restore (1d78bb87)
- **backup**: Restore via Staging + Anwendung beim Start (6aa1de45)
- **backup**: Restore-API (Download, Rollback, Upload) + Neustart-Schalter (96851115)
- **backup**: verschlüsseltes Voll-Backup als ein portables .lcmbak-Archiv (6724d8c4)
- **core**: fundament - AES-GCM-verschlüsselung, LCM-domain-modelle, rollen (31c06995)
- **docker**: aktionen - compose-update, image-pull, inventar-refresh + api (37a5bfcc)
- **docker**: demo-daten, e2e-tests und doku - v0.7.0 (b3b70559)
- **docker**: frontend - docker-tab, globale übersicht, settings (c9baa8c5)
- **docker**: image-cve-scan mit trivy, quellengetrennte funde, ampel (8fc0e3b9)
- **docker**: inventar von containern und images per ssh-scan (60077a11)
- **docker**: ungenutzte images loeschen + prune-gruppenregel (v0.8.0) (475222cb)
- **docker**: zentraler registry-update-check der image-tags (d72fb0cd)
- **firewall**: aktivieren/deaktivieren + konfigurierbare ports, pro server und als gruppenregel (87f21f05)
- **frontend**: responsive navbar, einstellungs-sektion, linux-benutzer-ui (37af4156)
- **frontend**: svelte-5-ui für alle LCM-bereiche (02a0e155)
- **jobs**: health-checks in der job-historie ausblendbar (14a81f8c)
- **jobs**: inline-output, pagination und filter für die job-historie (0ef97ed4)
- **linux-users**: ssh-schlüsselpaar serverseitig generieren mit einmal-download (12e6878e)
- **linux-users**: tabellen-ansicht, popups, deprovisionieren vor löschen (11399c2c)
- **onboarding**: system-ssh-key + key-login fuer join/reconnect gehaerteter server (807ddd2c)
- **packages**: aktion + tägliche rule zum aktualisieren der paketliste (b65feaf8)
- **packages**: gezieltes paket-updaten pro server + neue paket-rule-typen (97b2094a)
- **provisioning**: user-zertifikat-verteilung, service↔user-zuordnung, aktivierungslinks (a9292eb3)
- **release**: Prerelease-Versionen unterstützen (Suffix aus VERSION) (524e582f)
- **repos**: http-quellen per klick auf https umstellen, katalog bekannter repositories (355708eb)
- **repos**: katalog bekannter paketquellen unter einstellungen pflegbar (537f3d43)
- **rules**: schedules bündeln mehrere rules; grundsatz-regeln werden bei jeder verbindung durchgesetzt (b509734a)
- **scheduler**: cron-scheduler, rule-ausführung, gruppen und monitoring (0942b334)
- **security**: 2FA/TOTP, ssh-hardening, firewall, HTTPS by default (c7bcb489)
- **security**: CVE-scan des paketbestands mit trivy (v0.4.0) (59cf6df9)
- **security**: IP-Allowlist für den Zugriff auf Weboberfläche und API (a6fd296e)
- **security**: Login-Policy serverseitig erzwingen (Token, 2FA, Passwortwechsel) (247c574f)
- **security**: Re-Authentifizierung beim eigenen Passwortwechsel (737ed8ba)
- **security**: SSH-/Job-Konsolen-Output at-rest verschlüsseln (AES-GCM) (b7b8560f)
- **security**: Server-Host und IP-Adressen at-rest verschlüsseln (AES-GCM) (427ebeea)
- **security**: Server-Name at-rest verschlüsseln (AES-GCM + HMAC-Blindindex) (b776a12e)
- **server**: apt und snap als getrennte paketverwaltungen ausweisen (e00dd11d)
- **server**: entfernen mit ziel-bereinigung vs. einfachem löschen (3616efcb)
- **server**: paketverwaltung für RHEL-familie (dnf/yum) und SUSE (zypper) (870235f8)
- **server**: reconnect-prozess - credentials neu setzen bei geänderten/ausgetauschten servern (b47103c2)
- **server**: snap-pakete als zweite paketverwaltung anzeigen (472ab81e)
- **server**: virtualisierung, OS-Support (LTS/EOL) und Status-Gründe (44cabcf2)
- **servers**: SSH-infrastruktur, zero-trust-onboarding und monitoring (b4518b97)
- **servers**: buttons 'Hardware aktualisieren' und 'Alles aktualisieren' (b74ca025)
- **storage**: Speicherprognose via linearer Regression (af14bce8)
- **storage**: festplatten-verlauf pro server (health-check misst stündlich) (c75816a7)
- **ui**: Dark Mode, Seiten-Übergänge und Design-Feinschliff (d5b7bdeb)
- **ui**: Konto-Pille mit Dropdown in der Navbar (spart Platz) (1154422f)
- **ui**: Konto-Seite über Navbar, Einstellungen sortiert, Schedules-Label (4b9c8d06)
- **ui**: cve-badges direkt an paket- und container-zeilen (bbc88f75)
- **ui**: echte Betriebssystem-Logos als PNG-Assets statt Inline-SVG (6ce2757a)
- **ui**: filter und pagination für die server-tabelle im dashboard (2db32b26)
- **ui**: firewall-popup schlägt docker-veröffentlichte ports vor (1f27cc79)
- **ui**: servergruppe nachträglich bearbeitbar (name + beschreibung) (edf8f5c7)
- **users**: linux-benutzer als eigenes modell, LCM-user-bearbeitung, schedule-umbau, 2FA-QR (32f6d225)
- E-Mail-/Webhook-Kanäle, Proxmox-Erkennung, Dark-Mode-Feinschliff und Session-Härtung (c1f37340)
- linux-user-aktivierungslinks, user-modals, gruppen-server-zuordnung, server-optik (ae1641cb)
- neue server automatisch in system-gruppe; reservierte usernamen sperren (057be0be)
- projektbasis aus gosvelte-kit-template - LCM-rebranding, spezifikation und umsetzungsplan (9ea0bcbe)
- ssh-härtung aufheben (toggle) + custom-aktionen als rule-typ (a52c7df5)

### 🐛 Bugfixes

- **alerts**: alert_events auf UUID-Primärschlüssel (7795a481)
- **alerts,backup**: alarme-seite laedt beim mount, restore meldet ab, backup_dir aus config (b5223be7)
- **apt-cache**: drop-in mit echten anführungszeichen schreiben (dash-printf) (95a7a64e)
- **ci**: ungültiges YAML im packages:deb-Script (Doppelpunkt im echo) (37dbc47e)
- **config**: Demo-Modus nur noch über das CLI-Flag --demo (eab8b711)
- **custom-actions**: kommandos als root (sudo) ausführen (18009662)
- **docker**: live-test-befunde - <no value>-labels und scan per digest (143f9d03)
- **groups**: rule an schedule speicherbar (schedule_id korrekt geparst) (64f3c647)
- **logs**: health-check-sessions wieder ausblendbar (40ddd926)
- **rules**: paket-rule ohne gültige paketliste liefert 422 statt 500 (d4c0ff26)
- **security**: Brute-Force-Schutz für Login und 2FA-Verify (efd62456)
- **security**: Go-Toolchain auf 1.26.5 (crypto/tls-CVE GO-2026-5856) (f34d959f)
- **security**: Mandantentrennungs-Lücken in drei Nebenpfaden schließen (87b313f6)
- **security**: Medium-Härtung (API-Keys, Injection, Datei-Rechte, Redaction) (0c8af45d)
- **security**: Transport-Härtung (CSP, HSTS, Timeouts, .gitignore, argon2) (25591a54)
- **seed**: Demodaten nur noch opt-in, Demo ohne Wartungs-Schedule (aa472842)
- **seed**: permissions und rollen bei jedem start abgleichen (28294e54)
- **server**: snap-paketverwaltung auch ohne installierte snaps anzeigen (279013d7)
- **ssh**: data race im output-capturing behebt sporadisch leere job-outputs (1817966b)
- **storage**: decommission mit job-historie + in-memory-DB-konsistenz (244dc3e7)
- **ui**: OS-Icons einheitlich groß und sichtbar; Proxmox-Mark vollständig (3026925a)
- **ui**: Username in der Navbar als erkennbare Konto-Schaltfläche (79c96f1c)
- **ui**: korrektes zweifarbiges Proxmox-Logo + weißer Kreis für Dark Mode (5641cae6)

### ♻️ Refactoring

- **docker**: Docker-Check als Rule des System-Sync-Schedules (af83bcaf)
- **ui**: servergruppen-seite auf tabellen + popups umstellen (e3a319b4)
- toten Code entfernen, Duplikate zusammenführen, Alert-Retention verdrahten (637b0433)

### 🔧 Sonstiges

- **backup**: portables verschlüsseltes Archiv + Restore/Download/Auto-Restart (71f854f8)
- **ci**: RENOVATE_TOKEN als geschützte CI-Variable (develop ist protected) (2ad79ccc)
- **e2e**: specs an neue frontend-struktur anpassen (1222ff19)
- **security**: live-integrationstest der SBOM→Trivy-CVE-Kette (edf91b06)
- .deb-Pakete beim Release auf den apt-Repository-Server ausrollen (d23da82a)
- Add new file plan (e97fea7c)
- Dependency-Bot (Renovate) für Go- und npm-Abhängigkeiten (32eb3759)
- Dokumentation auf den Stand v0.6.0 bringen (c0db24e2)
- Initial commit (e2bdbaf9)
- Release & apt-Deploy an ALLE Tests binden (inkl. e2e) (46f766ea)
- Roadmap auf Kern-Features eingedampft; Version 1.0.0-beta.1 (ecaef14b)
- buildnummer 60 (lokaler build) (5acae90f)
- check:commits toleriert Release-Commits (e9e1e470)
- debian-pakete (.deb) für amd64/arm64 mit systemd-dienst (13791557)
- e2e-webserver-timeout erhöhen und go-cache ergänzen (baac8055)
- readme-hinweis auf docker-image-aufräumen (118b7007)
- test (a00f127b)
- v0.10.0 - Doku zu Demo-Modus, Docker-Check-Verlagerung und UUID-PKs (2c44c307)
- v0.3.0 - multi-distro-paketverwaltung + snap, mit datenmigration (fedede09)
- zweisprachige Astro-Starlight-Doku-Website (DE/EN) in docs/ (d51f4b91)
