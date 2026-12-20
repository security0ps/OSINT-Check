# msgauth (Kopie)

Die Pakete `dkim` und `dmarc` stammen aus
[github.com/emersion/go-msgauth](https://github.com/emersion/go-msgauth),
Tag `v0.7.1`, Commit `07d6c45de657b6611d9c77c07192987a2b4c008d`, MIT-Lizenz (siehe `LICENSE`).

Einzige Änderung: `golang.org/x/crypto/ed25519` ist durch `crypto/ed25519`
aus der Standardbibliothek ersetzt (x/crypto leitet dort nur weiter). So
braucht OSINT-Check kein weiteres Fremdmodul. In `dkim/query_test.go` steht
zusätzlich `//go:debug rsa1024min=0`, weil ein Test absichtlich einen zu kurzen
RSA-Schlüssel erzeugt, was neuere Go-Versionen sonst ablehnen (gilt nur für
diesen Test, nicht für das Programm). Die Tests der Bibliothek sind
mitkopiert und laufen mit `go test ./...`.

Zwei weitere Änderungen nach dem Sicherheitsaudit vom 2026-12-09, jeweils
mit `OSINT-Check:` im Kommentar markiert:

- `dkim/header.go`: `headerPicker` baut einmal ein Verzeichnis Name ->
  Positionen auf, statt für jeden Eintrag in `h=` alle Header neu zu
  durchsuchen. Vorher wuchs der Aufwand quadratisch (263 KB Mail: 7 s).
- `dkim/verify.go`: höchstens `MaxHeaderKeys` (200) Einträge in `h=`, sonst
  permerror "too many header fields in h=".

Zusatz vom 2026-12-09: `dkim/osint.go` (nicht aus go-msgauth) stellt mit
`HeaderFields` den Header-Leser der Signaturprüfung nach außen bereit. Die
Prüfung auf doppelte From-Felder in `internal/mailauth` nutzt ihn, damit sie
den Kopf genau so sieht wie die Signaturprüfung.

Änderung vom 2026-12-18 (1.7.0), mit `OSINT-Check:` markiert:

- `dkim/verify.go`: Passt der Body-Hash nicht, wird die Kopfsignatur
  trotzdem geprüft. Ist sie gültig, kommt der Fehler `bodyChangedError`
  („Text nach der Signatur verändert, Kopfzeilen gültig signiert“), sonst
  wie bisher „body hash did not verify“. Beides bleibt ein Fehler, keine
  Bestätigung. `isFail` erkennt den neuen Fehler.
- `dkim/osint.go`: `IsBodyChanged`.
- `dkim/verify.go`: `VerifyOptions.IgnoreExpiration`. Ist es gesetzt, wird
  eine Signatur nach Ablauf von `x=` trotzdem geprüft; `Expiration` bleibt
  gesetzt. RFC 6376, 3.5 erlaubt beides. OSINT-Check prüft Mails oft Tage
  nach der Zustellung, viele Versender setzen `x=` nur Stunden nach `t=`.

Aktualisieren: neuen Tag von GitHub holen, die Dateien ersetzen, die
Ersetzung oben wiederholen, Tests laufen lassen und Commit hier eintragen.
