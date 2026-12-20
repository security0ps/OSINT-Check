package dkim

// OSINT-Check: Zusatz zur Bibliothek (nicht aus go-msgauth).

import (
	"bufio"
	"io"
	"strings"
)

// HeaderFields liest den Kopf einer Mail mit demselben Code wie die
// Signaturprüfung und gibt die Felder als [Name, Wert] zurück, Name klein
// geschrieben und ohne Leerraum, in der Reihenfolge der Mail. ok ist false, wenn ein Feld keinen
// Doppelpunkt hat; err ist gesetzt, wenn der Kopf nicht vollständig lesbar
// ist (z. B. keine Leerzeile vor dem Text). So sehen die Prüfung auf doppelte
// Absender und die Signaturprüfung immer dieselben Felder.
func HeaderFields(r io.Reader) (fields [][2]string, ok bool, err error) {
	h, err := readHeader(bufio.NewReader(r))
	ok = true
	for _, kv := range h {
		if !strings.Contains(kv, ":") {
			ok = false
		}
		k, v := parseHeaderField(kv)
		fields = append(fields, [2]string{strings.ToLower(k), v})
	}
	return fields, ok, err
}

// bodyChangedError: Die Kopfzeilen sind gültig signiert, aber der Text passt
// nicht mehr zur Signatur (z. B. nach der Zustellung verändert). Weiterhin
// ein Fehler, keine Bestätigung.
type bodyChangedError string

func (err bodyChangedError) Error() string { return "dkim: " + string(err) }

// IsBodyChanged meldet, ob nur der Text nicht zur Signatur passt, die
// Kopfzeilen aber gültig signiert sind.
func IsBodyChanged(err error) bool {
	_, ok := err.(bodyChangedError)
	return ok
}
