# The Shunt für Android

Stand: 14.10.2026 nachmittags (Branch `android`, Worktree `~/projects/The_Shunt-android`, nur lokal).

## Zwei Varianten (Flavors)

- `github`: die APK aus dem GitHub-Release, aktualisiert sich selbst (Update-Bereich lädt, prüft die signierte Prüfsummenliste und installiert; Berechtigung `REQUEST_INSTALL_PACKAGES`).
- `play`: das App Bundle (`.aab`) für Google Play. Ohne `REQUEST_INSTALL_PACKAGES` (`src/play/AndroidManifest.xml`), der Update-Bereich zeigt nur „neue Version da“ (Check gegen GitHub) und öffnet die Play-Seite der App; Play selbst spielt das Update ein. Die Pipeline signiert das Bundle mit demselben Schlüssel (Upload-Key); Google signiert die ausgelieferten APKs neu, die Play-App lässt sich deshalb nicht über die GitHub-APK installieren (und umgekehrt).
- Gemeinsamer Code in `src/main`, Unterschiede in `src/github` und `src/play` (`UpdateGithub.kt` / `UpdatePlay.kt`).

## Idee

Android gibt einer VPN-App **genau ein** TUN-Interface (`VpnService`), und es kann nur eine
VPN-App gleichzeitig aktiv sein. Mehrere Tunnel gleichzeitig gehen trotzdem – so wie bei
Rethink DNS (firestack): Das TUN wird **in der App** von einem Userspace-Netzwerkstack
(gVisor) terminiert, und jede neue Verbindung wird von der App selbst neu aufgebaut:

```
App A ─┐                         ┌─ WireGuard "laptop" (eigener gVisor-Netstack) ─► Server 1
App B ─┼─► TUN ─► gVisor-Stack ──┼─ WireGuard "sd1"    (eigener gVisor-Netstack) ─► Server 2
App C ─┘   (10.111.0.2)   │      ├─ direct: normaler Socket (Shunt ist vom eigenen VPN ausgenommen)
                          │      └─ block:  RST / kein Antwort-Datagramm
                          └─ UID der Verbindung: ConnectivityManager.getConnectionOwnerUid()
```

- **Pro App eine Route** (`direct`, `block`, `tunnel:<name>`), Rest über die Standard-Route.
- **DNS pro Route:** Die VPN meldet `10.111.0.53` als DNS-Server. Anfragen dorthin gehen zum
  DNS-Server der Route der fragenden App: Tunnel → `DNS=` aus der WireGuard-Datei (sonst
  1.1.1.1 *durch den Tunnel*), direct → `direct_dns`. Dahinter eine Liste (`dns_servers`,
  Standard 1.1.1.1, 8.8.8.8): antwortet der Server der Route nicht binnen 2 s, wird der nächste
  gefragt (`internal/splitstack/dnslist.go`). `ignore_tunnel_dns` lässt den der Tunnel-Datei weg.
  Anfragen über TCP laufen genauso, auch durch den DNS-Filter (`dnstcp.go`).
- **Apps mit eigenem DNS-Server** (`app_dns` pro App, `dns_mode` für alle, `internal/splitstack/dnsmode.go`),
  Einzelheiten [unten](#apps-mit-eigenem-dns-server).
- **Tunnel bei Bedarf** (`on_demand`, `internal/splitstack/ondemand.go`): ein WireGuard-Tunnel, den
  keine App nutzt, wird nach 3 min geschlossen und bei der ersten Verbindung neu gebaut (Platzhalter
  im Tunnel-Verzeichnis, Status `idle`). Tunnel unter einem OpenVPN-`via` schlafen nie.
- **Fail closed:** Ein Tunnel, der nicht hochkommt, oder eine unbekannte Route blockiert –
  nichts fällt auf direct zurück.
- Die Shunt-App selbst ist per `addDisallowedApplication` ausgenommen: ihre Sockets
  (WireGuard-UDP, direct-Verbindungen, Endpoint-Auflösung) gehen ohne Schleife ins echte Netz.

## Aufbau

| Teil | Inhalt |
|---|---|
| `internal/splitstack/` | plattformneutraler Kern (auch für Windows, siehe `WINDOWS.md`): gVisor-Stack, Routen pro App-ID, WireGuard-Tunnel mit eigenem Netstack (nutzt `internal/wgconf`), DNS pro Route + DNS-Filter (`internal/blocklist`), `NetworkChanged` |
| `mobile/` (Go, `//go:build linux`) | dünne gomobile-Hülle: TUN-fd → fdbased-Endpoint, UID → App-ID |
| `mobile/mobile_test.go` | End-to-End ohne Android: echter WireGuard-Server im Test, App-Seite als zweiter gVisor-Stack über ein Socketpair. Prüft Tunnel, DNS-Umleitung, block, direct, kaputten Tunnel, Live-Regelwechsel, Netzwechsel, DNS-Filter und **zwei Tunnel gleichzeitig pro App** |
| `test/android/` | `wgserver` (zwei WireGuard-Server „home“/„work“ für den Emulator) und `emulator-test.sh`: Routen pro App, DNS, DNS-Filter, WLAN aus/an – **auf Android 15 (Emulator) alles grün** |
| `android/` | Kotlin + Jetpack Compose: `ShuntVpnService` (VpnService, UID-Lookup), `Store` (Einstellungen als JSON), `MainActivity` (Status, Tunnels, Apps) |
| `android/build-core.sh` | baut `mobile/` mit gomobile zu `android/app/libs/shunt-core.aar` |

API zwischen Kotlin und Go (gomobile, Java-Paket `org.theshunt.mobile`):

- `Mobile.start(tunFd, configJson, platform)` → `Engine` (`stop()`, `status()` JSON, `setRules(json)`, `networkChanged()`)
- `Mobile.checkWireGuard(text)` → Kurzinfo JSON oder Fehler (Import-Prüfung)
- `Platform`: `ownerUid(proto, srcIP, srcPort, dstIP, dstPort)`, `log(msg)`

Config-JSON: `{"tunnels":[{"name":"laptop","conf":"<wg-quick>"}], "default":"tunnel:laptop",
"apps":{"10123":"direct"}, "app_dns":{"10123":"redirect"}, "direct_dns":"1.1.1.1"}` – die App speichert Paketnamen und setzt
beim Start die UIDs ein.

## Bauen

```sh
# einmalig: SDK unter ~/Android (siehe ~/Android/setup.sh), dazu
#   platforms;android-35, build-tools;35.0.0, ndk;27.2.12479018, Gradle 8.11
android/build-core.sh                      # Go-Kern -> app/libs/shunt-core.aar
cd android && ./gradlew assembleGithubDebug      # -> app/build/outputs/apk/github/debug/app-github-debug.apk (Wrapper lädt Gradle 8.11.1, Prüfsumme geprüft)
adb install -r app/build/outputs/apk/github/debug/app-github-debug.apk
./gradlew bundlePlayRelease          # -> app/build/outputs/bundle/playRelease/app-play-release.aab (für Google Play)
```

Go-Tests: `go test ./mobile/ ./internal/splitstack/`. Emulator-Test (Emulator läuft,
`adb` verbunden): `test/android/emulator-test.sh`. `android/build-core.sh` findet `javac` auch unter `$JAVA_HOME` oder `~/Android/jdk`.

## Betrieb: gut zu wissen

- **Ohne „Verbindungen ohne VPN blockieren“ ist die App kein Kill-Switch.** Gemessen im Emulator (Messlabor 25.10.2026): (1) beim Einschalten gehen für etwa 50 ms DNS-Anfragen an die VPN-DNS-Adresse über das WLAN, bevor Android alles ins VPN schickt; (2) Apps, deren Socket vor dem VPN ans WLAN gebunden war, bleiben dort (Google-Push baute ~6 s nach dem Start eine Verbindung direkt übers WLAN auf); (3) `netd` prüft bei jedem Einschalten DoT (Port 853) an der VPN-DNS-Adresse, auch übers WLAN (keine Namen, aber die Adresse ist sichtbar). Darum: Einstellungen → Netzwerk → VPN → The Shunt → beide Schalter an (Always-on und „Verbindungen ohne VPN blockieren“).
- **Was Androids Sperre nicht abdeckt** (gemessen 27.12.2026, Emulator mit Android 15, echte Test-App): Solange kein VPN da ist, bleiben TCP, Java-DNS (`InetAddress`) und `DnsResolver` zu. Natives `getaddrinfo` **ohne** `AI_ADDRCONFIG` (etwa `ping`) geht dagegen im Klartext hinaus, und zwar jede Abfrage, so lange das VPN weg ist: nach `force-stop` 135 von 135 Namen in 3 Läufen. Mit dem Flag blieb unter derselben UID alles zu. Es liegt an Android, nicht an der App: WG Tunnel zeigt dasselbe. Chrome: 2 von 51 Namen, Auslöser unklar. Betroffen sind force-stop, vermutlich auch die Zeit vom Hochfahren bis zum Start des VPN (nicht gemessen), und der Fall, dass beide Prozesse der App zugleich sterben; früher auch jeder Absturz und einzelne Neustarts.
  - *Privates DNS „streng“* (Anbieter eingetragen) verhinderte Klartextnamen (0 von 12). Im Labor war aber kein DoT-Server erreichbar, es löste also gar nichts auf. Nebenwirkung: Android fragt dann den Anbieter statt `10.111.0.53`, die Namen kommen am DNS der Route und am DNS-Filter vorbei, und mit `redirect` für alle löst nichts mehr auf (siehe [unten](#apps-mit-eigenem-dns-server)). Wie sich beides im Alltag verträgt, ist nicht getestet. „Automatisch“ hilft nicht (30 von 30 im Klartext).
- **`force-stop`** (App-Info → Beenden erzwingen) beendet beide Prozesse und löscht auch den Watchdog-Job: das VPN kommt erst wieder, wenn die App geöffnet wird. Mit Sperre ist das Handy bis dahin offline, bis auf die nativen DNS-Abfragen (siehe oben), ohne Sperre ist alles offen. Always-on startet in diesem Fall nicht neu. Eine App kann daran nichts ändern.
- **Absturz** (`Guard.kt`): Stirbt der Prozess mit dem Go-Kern, bleibt das Netz gesperrt und das VPN kommt sofort wieder.
  - *Ursache des alten Lochs:* Mit dem Prozess schloss sich das TUN. Androids VPN-Code löst darauf seine Bindung an den Dienst, meist bevor der ActivityManager den Tod bemerkt hat. Der Aufruf scheitert (`DeadObjectException`), der Dienst verliert dort seinen Prozess, und beim Verbuchen des Todes gibt es nichts mehr neu zu starten: `START_STICKY` läuft ins Leere.
  - *Wächter:* `GuardService` läuft in einem eigenen kleinen Prozess (`:guard`, ohne Go-Kern) und hält eine Kopie des TUN-Deskriptors. Das TUN bleibt also stehen, niemand liest es: alles gesperrt statt offen. Den Tod sieht er über einen Binder, startet das VPN neu, und der neue Prozess übernimmt dasselbe TUN. Stopp, „Trennen“ und eine andere VPN-App geben die Kopie frei. Nimmt Android das VPN weg, während der Hauptprozess tot ist, startet der Wächter es nicht neu (außer bei Panik, dann holt es der Watchdog-Job).
  - *Gemessen* (Emulator, App im Hintergrund, Takt 0,17 s mit vier DNS-Wegen und TCP v4/v6): vorher 10 von 10 `kill -9` offen, 30–58 s bis zum Watchdog. Nachher Android 15: 22 `kill -9` ohne und 10 mit Androids Sperre, dazu 5 Signale SIGABRT/SIGSEGV an den Kern: nichts im Klartext, der Kern lief nach 0,4–1,5 s wieder (einmal 4,7 s, als auf dem Rechner nebenher gebaut wurde). Android 14 (3 Läufe) und Android 11 (4 Läufe): ebenso, 0,3–0,4 s.
  - *Beide Prozesse zugleich tot* (Speichermangel, Hersteller-„Aufräumer“): offen, bis Android den Wächter neu startet, 2–17 s (Android wartet bei wiederholten Toden länger: 1, 4, 16 s …). Letzte Reserve ist der Watchdog-Job (`Watchdog.kt`): Solange das VPN läuft, schiebt der Dienst ihn alle 10 s um 30 s in die Zukunft; Android führt ihn aus, wann es ihm passt (30–74 s).
  - *Absturzschleife:* Nach 4 Abstürzen hintereinander, jeder binnen 60 s nach dem Start, startet der Kern nicht mehr: alles bleibt gesperrt, die Benachrichtigung nennt den Grund und bietet „Erneut versuchen“. Ein Start von Hand setzt die Zählung zurück.
  - *Kosten:* 7–12 MB Arbeitsspeicher (PSS, Release-Bau; Hauptprozess 32–41 MB), kein Timer und kein Aufwecken: in 6,5 Minuten Leerlauf 0,03 s Rechenzeit. Akku auf einem echten Handy nicht gemessen.
- **Neustart** („Neu starten“, geänderte Tunnel): das TUN bleibt dasselbe, 0 Treffer in 20 Neustarts ohne und 5 mit Androids Sperre. Ein neues TUN neben dem alten aufzubauen reicht nicht: Android nimmt das alte einige Millisekunden vor den neuen Routen aus dem Netz (4 von 10 Neustarts mit Klartext).
- **Kachel „Shunt VPN“** (`VpnTile.kt`): schaltet das VPN über dieselben Dienst-Aufrufe wie der Schalter in der App. Ausschalten geht nur mit entsperrtem Handy, Einschalten auch gesperrt. Gescheiterter Start (alles gesperrt): eigenes Symbol und „Fehler – kein Internet“, Tippen öffnet die App. Ohne Tunnel oder ohne Zustimmung ist sie grau; graue Kacheln nehmen in Android kein Tippen an. Mit Androids Sperre („Verbindungen ohne VPN blockieren“) ist das Handy nach dem Ausschalten offline, genau wie beim Schalter in der App. `VpnService.prepare()` darf nur beim Tippen laufen, nie für die Anzeige: Der Aufruf kann das VPN einer anderen App beenden.
- **Panik** (`Panic.kt`, `PanicReleaseActivity.kt`, `PanicWidget.kt`, `PanicTile.kt`): alles gesperrt, bis jemand PIN, Muster oder Passwort des Handys eingibt.
  - *An* geht sofort, ohne Rückfrage und auch bei gesperrtem Handy: Knopf in der App, Kachel, Benachrichtigung, Widget. Jeder Weg ruft `Panic.turnOn`, das nie umschaltet. Der Zustand wird zuerst gespeichert (`panic`-Preferences), dann dem Kern gegeben. Läuft kein VPN, startet es gesperrt (Startoption `"panic": true`); ein VPN, das nur die Panik gestartet hat, geht beim Aufheben wieder aus.
  - *Aus* geht nur über `PanicReleaseActivity`: `BiometricPrompt` nur mit `DEVICE_CREDENTIAL` (Android 11+), auf Android 10 `createConfirmDeviceCredentialIntent` (dort bietet Android evtl. den Fingerabdruck an, das lässt sich nicht abschalten). Abbruch oder Fehler: bleibt gesperrt. Ohne Bildschirmsperre genügt eine Bestätigung, die App sagt das.
  - *Umwege:* `ACTION_STOP` wird im Dienst abgelehnt, solange Panik an ist; das gilt für Schalter, VPN-Kachel und Benachrichtigung zugleich. „Pass“ und Lecktest sind ausgeblendet, eine laufende Pass-Zeit endet. „Neu starten“ und geänderte Regeln oder Tunnel sind erlaubt, sie öffnen nichts. Nach Neustart des Handys oder App-Update startet `PanicReceiver` das VPN gesperrt, auch ohne Always-on. „Trennen“ in Androids VPN-Dialog oder eine andere VPN-App: The Shunt holt sich das VPN nach etwa 1 s zurück, bei Wiederholung innerhalb von 30 s erst über den Watchdog-Job.
  - *Nicht zu verhindern* (entsperrtes Handy in fremder Hand): Beenden erzwingen, Deinstallieren, App-Daten löschen, dem VPN in den Einstellungen die Erlaubnis nehmen („Entfernen“), ein anderes VPN als Always-on eintragen. Mit Always-on + „Verbindungen ohne VPN blockieren“ bleibt das Handy dabei offline (DNS-Ausnahme bei `force-stop`: siehe oben), bis jemand auch diese Schalter ausschaltet; sie sind nicht durch die PIN geschützt. Ohne diese Sperre ist das Netz außerdem offen: nach dem Hochfahren bis zum Start der App, wenn beide Prozesse der App zugleich sterben für einige Sekunden, bei „Trennen“ für etwa 1 s. Darum nach der Panik das Handy sperren.
  - *Widget:* Die Taps sind explizite, unveränderliche PendingIntents an nicht exportierte Empfänger. Der Start des Vordergrunddienstes aus einem Widget-Tap ist laut Android-Doku erlaubt. „Aktiv“ zeigt es nur, wenn wirklich etwas sperrt (`PanicLogic.state`). Nach `force-stop` kann es veraltet sein: Android lässt die App dann nichts mehr zeichnen.
  - *Bildschirm mit sperren* (`LockScreen.kt`, aus): `DevicePolicyManager.lockNow()` über einen Geräteadministrator, der nur `force-lock` hat; laut Android-Doku ist danach PIN, Muster oder Passwort nötig, kein Fingerabdruck. Solange er aktiv ist, lässt Android die App nicht deinstallieren. In der Play-Variante fehlt der Empfänger im Manifest (vorsorglich: die Regeln von Google Play dazu sind nicht geklärt), der Schalter ist dort und im Arbeitsprofil ausgeblendet; verbietet die Verwaltung eines Diensthandys Geräteadministratoren, sagt die App das.
- **Arbeitsprofil:** Die App läuft im privaten und im Arbeitsprofil getrennt, mit eigenen Daten und eigenem VPN. **Nicht dieselbe Tunnel-Konfig (gleicher privater Schlüssel) in beiden Profilen benutzen:** Zwei Geräte mit einem Schlüssel stören sich (Emulator: 28–50 % Verlust). Pro Profil einen eigenen Peer am Server anlegen.
- **Regel geändert:** Wird die Regel einer App geändert, werden ihre offenen Verbindungen gekappt (sie liefen über den alten Weg). Ein Browser zeigt dann einmal `ERR_NETWORK_CHANGED`, Neuladen geht.
- **Tunnelschlüssel im Keystore:** Konfig, Benutzer und Passwort jedes Tunnels liegen in `settings.json` mit einem AES-GCM-Schlüssel aus dem Android Keystore versiegelt (`Vault.kt`, StrongBox wenn vorhanden). Alte Klartext-Dateien werden beim ersten Start umgestellt. Fehlt der Schlüssel (andere Hardware, Kopie zurückgespielt), ist der Tunnel „gesperrt“: seine Routen blockieren, löschen und neu importieren. Test auf echtem Keystore: `./gradlew connectedPlayDebugAndroidTest` (überschreibt `settings.json`, nur auf Testgerät/Emulator; noch nicht gelaufen, Auftrag für den Desktop).
- **Startdateien von openvpn/Tor:** `tunnel.ovpn` (mit Schlüsseln) und `torrc` (mit Brücken) liegen nur während des Starts im App-Ordner und werden danach überschrieben und gelöscht; Reste nach Absturz räumen App-Start, VPN-Start und VPN-Stopp weg (`internal/secfile`, `splitstack.CleanWorkDir`).
- **Erster Tunnel:** Bei einer frischen Installation ist der Standardweg `block`. Der erste importierte Tunnel wird automatisch Standardweg, sonst hätte keine App Internet.

## Apps mit eigenem DNS-Server

Manche Apps fragen fest eingebaute Server (8.8.8.8) statt `10.111.0.53` und kommen so am DNS der Route und am Filter vorbei. Pro App (Reiter Apps, unter dem App-Namen, ab Profi) oder für alle (Reiter Tunnel; die Wahl pro App geht vor):

| Wahl | Port 53, UDP und TCP | Port 853, bekannte DNS-Server auf 443 |
|---|---|---|
| `allow` (Standard) | geht zum Server der App, auf dem Weg der App | wie jede Verbindung |
| `redirect` | jede Zieladresse wird beantwortet wie eine Anfrage an `10.111.0.53`: Weg der App, Filter, Domain-Regeln, nächster Server, Statistik, „Zuletzt blockiert“. Die Antwort trägt die Adresse, die die App gefragt hat | abgewiesen |
| `block` (nur pro App) | auch `10.111.0.53`: UDP sofort REFUSED, TCP sofort RST | abgewiesen |

- **Warum REFUSED:** NXDOMAIN hieße „den Namen gibt es nicht“ und könnte gemerkt werden; REFUSED sagt nur „hier nicht“. Abgewiesen heißt bei TCP RST; bei UDP (QUIC, DoQ) werden die Pakete verworfen, die App merkt es erst nach ihrer eigenen Wartezeit.
- **Port 443** wird nur bei Adressen abgewiesen, die nichts als DNS anbieten (Google, Cloudflare 1.1.1.x, Quad9, AdGuard, OpenDNS; Liste in `internal/doh/servers.go`). DoH auf geteilten Adressen (z. B. `cloudflare-dns.com` im CDN) sperrt nur der Name (`block_doh`), sonst gingen normale Webseiten kaputt. Unbekannte Anbieter und DNS auf anderen Ports gehen durch.
- **DNS im eigenen Netz:** `redirect` trifft auch Anfragen direkt an Router oder Pi-hole (192.168.x.x). Soll deren Filter gelten, den Server als DNS der Route eintragen oder die App auf `allow` stellen. Adress- und Port-Regeln gelten für umgeleitete Anfragen nicht (wie bei jeder DNS-Anfrage), nur Domain-Regeln.
- **Vorrang:** Panik und Weg `block` gehen vor; „alles durchlassen“ hebt die Wahl auf, was dabei aufging, wird am Ende gekappt. Über Tor löst Tor die Namen auf. Eine geänderte Wahl kappt die offenen DNS-Verbindungen der App, andere nicht.
- **Android 10:** Dort fragt der System-Resolver unter seiner eigenen UID. Die Wahl pro App gilt nur für Apps, die selbst einen Server fragen; `block` sperrt dort nicht, was die App über das System auflöst. Ab Android 11 kommen diese Anfragen unter der UID der App.
- **Privates DNS mit Anbieter** (Android-Einstellung) und `redirect` für alle vertragen sich nicht: Android besteht auf Port 853, dann löst kein Name mehr auf. Die App warnt.
- **UIDs:** Teilen sich Apps eine UID, gilt die strengste Wahl. Apps im Arbeitsprofil haben eigene UIDs und werden in der Shunt-App des Arbeitsprofils eingestellt. Unbekannter Besitzer: die Wahl für alle.
- **Noch zu messen (Emulator):** ob Androids gemeinsamer DNS-Zwischenspeicher einer App mit `block` Namen liefert, die eine andere App gerade aufgelöst hat (dann sieht unser Kern die Anfrage nie).

## Offen / nächste Schritte

- Test auf einem echten Handy (eigene WireGuard-Peers nötig, nicht die des Laptops).
- DNS-Filter-Stufen pro App wie auf dem Desktop (jetzt: an/aus pro App, Listen global).
- Apps mit Route `direct` per `addDisallowedApplication` ganz am VPN vorbei (spart Akku);
  braucht dann einen VPN-Neustart bei Regeländerung.
- WLAN-Profile wie auf dem Desktop (SSID → Standard-Route).
- ICMP (Ping) wird nicht weitergeleitet.
- Export/Import der Einstellungen, Regeln vom Desktop übernehmen.
