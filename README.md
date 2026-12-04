# HSP-Spotify

Spotify-Plugin für HomeSphere. Es verbindet ein oder mehrere Spotify-Konten über die offizielle Web API und zeigt sie als Mediaplayer:
Was gerade läuft, Wiedergabe steuern, Lautstärke, Zufallswiedergabe, Wiederholen, Wiedergabegerät (Spotify Connect) und Playlists.
Plugin-ID: `spotify`. Voraussetzung: HomeSphere ab 0.8.3 (neue Mediaplayer-Befehle).

## Was es kann

Je Konto legt das Plugin ein Gerät „Spotify – <Kontoname>“ an:

| Funktion | Art | Hinweis |
|---|---|---|
| **Wiedergabe** | Mediaplayer | Befehle: Wiedergabe/Pause, `turn_on` (fortsetzen), `turn_off` (Pause), Weiter, Zurück, Lautstärke, `shuffle`, `repeat` (`off`/`all`/`one`), `select_source`, `play_media` |
| Abo | Sensor, Diagnose | Premium / Kostenlos; standardmäßig deaktiviert |

Alles andere läuft über den Mediaplayer „Wiedergabe“:

- **Zustand:** `on`/`playing`, `media_title`, `media_artist`, `media_album` (bei Podcast-Folgen: Herausgeber und Sendung), `position` und
  `duration` in Sekunden, `volume`, `shuffle`, `repeat` (`off`/`all`/`one`; Spotify: `off`/`context`/`track`) und `source`.
- **Quelle (`select_source`):** `source_list` enthält die Namen der Spotify-Connect-Geräte; das Plugin ordnet den Namen der Geräte-ID zu und
  überträgt die Wiedergabe. Gleiche Namen werden nummeriert („Echo“, „Echo (2)“). `source` ist das aktive Gerät.
- **Medien (`play_media`):** `media_list` enthält die eigenen Playlists (bis 200, Art `playlist`, ID = Playlist-URI); Auswählen startet die
  Wiedergabe. Andere IDs lehnt das Plugin ab.
- **Titelbild (`media_image_url`):** Der Kern zeigt nur eingebettete Bilder. Das Plugin lädt deshalb das kleinste Bild ab 64 px von
  `i.scdn.co` (nur https, mit Zeitlimit, höchstens 100 KB, Inhaltstyp JPEG/PNG/WebP geprüft) und liefert es als `data:`-URL. Pro Titel wird
  einmal geladen; bei einem Fehler fehlt das Bild (neuer Versuch frühestens nach 2 Minuten).

Die Namen folgen der Systemsprache (de/en). Ohne aktives Gerät ist `source` leer; Wiedergabe startet dann auf dem zuletzt bekannten bzw. ersten
Connect-Gerät. Mehrere Konten sind möglich. Die frühere Aufteilung in einzelne Fähigkeiten (Zufallswiedergabe, Wiederholen, Wiedergabegerät,
Playlist, Titel/Interpret/Album/Position/Länge/Cover) entfällt ab Version 0.2.0.

Der Mediaplayer-Schalter „an“ bedeutet „spielt gerade“. Stumm schalten und Tasten gibt es bei Spotify nicht; Suchen/Spulen, Warteschlange und
„Lieblingssongs“ kennt der HomeSphere-Kern für Mediaplayer nicht (siehe Grenzen).

## Einrichtung

### 1. Spotify-App anlegen (einmalig)

1. Auf <https://developer.spotify.com/dashboard> mit dem Spotify-Konto anmelden und **Create app** wählen.
2. Name und Beschreibung frei wählen. **Redirect URI**: `http://127.0.0.1:8888/callback` (genau so, mit `127.0.0.1`, nicht `localhost`).
3. Bei „Which API/SDKs are you planning to use?“ **Web API** ankreuzen, speichern.
4. In den App-Einstellungen die **Client ID** kopieren (32 Zeichen). Ein Client Secret wird nicht gebraucht.
5. Apps im Entwicklungsmodus erlauben nur eingetragene Nutzer: unter **User Management** jedes Konto eintragen, das verbunden werden soll
   (auch das eigene). Der Besitzer der App braucht für den Entwicklungsmodus ein Premium-Abo.

### 2. Konto hinzufügen

**Verwaltung → Geräte & Dienste → Integrationen → Gerät hinzufügen → „Spotify-Konto hinzufügen“**:

1. Client ID eintragen (ab dem zweiten Konto ist sie vorbelegt) und **Anmeldung vorbereiten**.
2. Die angezeigte Adresse im Browser öffnen (Link oder Adresse kopieren), bei Spotify anmelden und den Zugriff erlauben.
3. Der Browser landet auf einer Fehlerseite (`127.0.0.1:8888` ist nicht erreichbar) – das ist gewollt. Die **ganze Adresse** aus der
   Adresszeile kopieren, in das Feld einfügen und **Verbinden** (oder Enter).

Das Plugin prüft den `state` der Adresse (ohne passenden `state` wird sie abgelehnt), tauscht den Code gegen Tokens (PKCE) und speichert nur den
Refresh-Token. Dieselbe Anmeldung noch einmal durchlaufen erneuert ein Konto. Die Übersicht (Plugin-Seite „Spotify“) listet die Konten nach Namen
und bietet „Entfernen“.

## Sicherheit

- OAuth Authorization Code mit PKCE (S256), `state` Pflicht; kein Client Secret, kein Spotify-Passwort im Plugin.
- Der Refresh-Token liegt in `accounts.json` im Datenverzeichnis des Plugins (Modus 0600, atomar geschrieben); Access-Tokens nur im Speicher.
  Tokens, Code und Verifier stehen weder in Logs noch in Zuständen, Fehlern oder Aktionsergebnissen (per Test geprüft).
- HTTP: Timeouts, Antwortgrößenlimit, Weiterleitungen werden nie verfolgt, TLS-Prüfung an.
- Alle Plugin-Aktionen sind nur für Administratoren.

## Verhalten und Grenzen

- Spotify hat keine Push-API: Abfrage alle `poll_seconds` (Standard 5 s) während der Wiedergabe, im Leerlauf seltener (mindestens 15 s);
  Geräteliste alle 30 s, Playlists alle 5 min, Befehle lesen den Zustand sofort neu.
- HTTP 429: `Retry-After` wird beachtet; bis dahin gehen keine Anfragen raus, der letzte Zustand bleibt stehen, eine Warnung pro Ereignis.
- Steuerbefehle verlangen Spotify Premium. Kostenlose Konten zeigen nur an; Befehle antworten mit „Premium nötig“.
- Abgelaufene/widerrufene Anmeldung: Fähigkeiten „nicht verfügbar“ (Grund: neue Anmeldung nötig) – Konto erneut verbinden.
- Spotify nicht erreichbar: „nicht verfügbar“, eine Warnung pro Zustandswechsel.
- Die Plugin-Seiten laufen in einer Sandbox ohne Popups: der Anmelde-Link wird per Schaltfläche über `window.smarthome.openExternal` geöffnet
  (HomeSphere fragt vorher nach). Die Adresse bleibt zusätzlich als Kopierfeld sichtbar; bei zu vielen Versuchen oder älterem Kern ohne
  `openExternal` die Adresse von Hand in den Browser einfügen.
- Nicht abgebildet, weil der Kern es für Mediaplayer nicht kennt: Suchen/Spulen, Warteschlange, Lieblingssongs, Medienwahl außerhalb der Playlists.

## Geprüft und angenommen

Geprüft per Tests gegen lokale Fakes (kein echter Spotify-Zugriff): PKCE-Vektor (RFC 7636), Anmeldung inkl. Fehlerfälle, Token-Erneuerung und
-Rotation, 401/429/Ausfall, alle Befehle, Mehrkonten, Persistenz, Texte de/en, Sandbox-Regeln der Seite.
**Nicht gegen das echte Spotify getestet:** Aufbau der API-Antworten und Fehlerformate (nach der öffentlichen Dokumentation nachgebaut), der
echte Anmeldeablauf im Browser, das Verhalten von `openExternal` im Browser, die Bildgrößen und Inhaltstypen von `i.scdn.co` und die Spotify-Ratenlimits.

## Docker

Kein Netzwerkzugriff außer ausgehendem HTTPS zu `accounts.spotify.com`, `api.spotify.com` und `i.scdn.co` (Titelbilder); kein Host-Netzwerk nötig.

## Installation

In HomeSphere unter **Verwaltung → Erweiterungen → Plugins → Von GitHub installieren** die Repo-URL
`https://github.com/Code-Sphere-Development/HSP-Spotify` eintragen. HomeSphere lädt das Paket des neuesten Releases für die eigene Plattform
(linux/amd64, linux/arm64, darwin/arm64). Die Pakete sind nicht signiert: nur aus diesem Repo installieren.

## Entwicklung

`make build`, `make test`, `make check SMARTHOME=<pfad>/smarthome`, `make package`. Das SDK kommt per `replace` in einer lokalen `go.work`
(nicht eingecheckt); der Release-Workflow baut gegen HomeSphere `v0.8.3`.

## Logo

Das Logo (`plugin/ui/logo.svg`) stammt von [Simple Icons](https://simpleicons.org) (CC0). Die Marke gehört ihrem jeweiligen Inhaber; die Nutzung des Logos bedeutet keine Verbindung zum Inhaber.
