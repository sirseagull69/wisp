# Wisp – KI-Antivirus für zu Hause

Wisp prüft Dateien in drei Stufen:

1. **Signaturen:** bekannte Schadsoftware per SHA-256-Liste (`signatures.txt`)
2. **Heuristik:** typische Virenmerkmale, z. B. Tarn-Endungen (`rechnung.pdf.exe`), gepackter Code, Autostart-Befehle, Keylogger-Funktionen, Discord-Stealer-Spuren oder fehlende Signatur
3. **KI-Modell (optional):** EMBER/LightGBM für Windows-Programme

Funktionen:
- **Verhaltens-Wächter:** versteckte Köder-Dateien in Dokumente/Desktop/Bilder/Downloads; fasst ein Programm sie an, wird es gestoppt (Ransomware). Erkennt außerdem gefährliche Befehle (Schattenkopien löschen, versteckte PowerShell, Code direkt aus dem Netz) und Massen-Umbenennungen
- **Download-Wache:** prüft neue Dateien in Downloads und Desktop sofort (Ordner einstellbar)
- **Zip-Prüfung:** schaut in Zip-Dateien rein und erkennt passwortgeschützte Zips mit Programmen
- **Ausnahmen:** erlaubte Dateien merkt sich Wisp (per SHA-256), ganze Ordner lassen sich auslassen
- **Empfindlichkeit:** einstellbar von streng bis locker
- **Autostart-Wache:** meldet neue Autostart-Einträge
- **Scans:** Schnell-, Voll-, Ordner- und Datei-Scan
- **Quarantäne:** verschoben und verschlüsselt, wiederherstellbar
- **Fund-Fenster** bei der Download-Wache, beim Scan stattdessen eine Ergebnis-Liste am Ende plus Windows-Benachrichtigung
- **Tray-Symbol:** Fenster schließen = Wisp läuft unten rechts weiter, Beenden über Rechtsklick aufs Symbol
- **Mit Windows starten** (Schalter auf der Schutz-Seite)
- **Signatur-Update:** einmal am Tag automatisch von MalwareBazaar, oder per Knopf

> Wisp ist ein Bastelprojekt und **kein Ersatz für den Windows Defender**. Lass den Defender an, Wisp läuft zusätzlich als „zweite Meinung“.

---

## Installieren

Neueste **Wisp-Setup.exe** von der Releases-Seite laden: https://github.com/sirseagull69/wisp/releases/latest
Doppelklick, fertig. Wisp landet im Startmenü (optional auf dem Desktop) und taucht unter „Apps“ in den Windows-Einstellungen auf, inklusive Deinstallieren.

**Updates:** Wisp sucht alle paar Stunden selbst nach neuen Versionen. Gibt's eine, erscheint oben ein Banner „Update“. Ein Klick, dann lädt Wisp das Setup, installiert still und startet neu. Manuell geht's unter EINSTELLUNGEN → „Nach Updates suchen“.

Beim ersten Start meldet Windows evtl. „Unbekannter Herausgeber“ (nicht signiert): **Weitere Informationen → Trotzdem ausführen**.

**Testen:** Leg im Downloads-Ordner eine Datei `test.pdf.js` an (einfach ein paar Buchstaben reinschreiben). Wisp sollte sie nach ein, zwei Sekunden erwischen.

Wisp speichert alles unter `%APPDATA%\Wisp` (Log, Statistik, Quarantäne).

## KI-Modell

Wisp bringt ein KI-Modell aus **EMBER2024** mit (Datensatz mit 3,2 Mio. Dateien, gesammelt 2023–2024, Apache-2.0). Der GitHub-Build lädt es automatisch und packt es ins Setup. Es prüft Windows-Programme bis 12 MB und gibt eine Wahrscheinlichkeit für „Schadsoftware“ aus. Hält es eine Datei für harmlos, dämpft das Fehlalarme der Regeln.

## Neue Version veröffentlichen

In `engine/version.py` die `VERSION` hochzählen (z. B. `0.6.1`) und auf `main` pushen.
GitHub baut dann automatisch `Wisp.exe` und `Wisp-Setup.exe` (Workflow `.github/workflows/release.yml`) und hängt das Setup ans Release. Alle installierten Wisps finden das Update von selbst.

Lokal ohne GitHub: `Wisp-Setup.bat` baut und installiert direkt, `start.bat` startet aus dem Quellcode.

## Signaturen

Wisp lädt einmal am Tag die neuesten Hashes von MalwareBazaar (abuse.ch). Dafür braucht es einen kostenlosen Auth-Key von auth.abuse.ch, den du unter SCAN → ENGINE einträgst. Die Hashes landen in `%APPDATA%\Wisp\signatures_online.txt`. Eigene Hashes kannst du in `signatures.txt` eintragen, einen SHA-256 pro Zeile.
Schlägt das Update fehl, steht der Grund unter SCAN → ENGINE.

## Aufbau

```
wisp.py            Fenster + Schnittstelle zur Oberfläche
ui/index.html      Oberfläche (Radar-Look)
engine/scanner.py  Prüf-Engine (Signatur, Heuristik, KI)
engine/core.py     Scans, Download-Wache, Autostart-Wache
engine/quarantine.py
engine/autostart.py
engine/store.py    Einstellungen, Log, Statistik (JSON)
```
