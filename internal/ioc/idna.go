package ioc

import (
	"strings"

	"golang.org/x/net/idna"
)

// Hostnamen werden nach UTS 46 normalisiert, so wie Browser und
// DNS-Auflöser es tun (golang.org/x/net/idna, Lookup-Profil): Groß- und
// Kleinschreibung, Vollbreite, Ligaturen, Kompatibilitätszeichen, Unicode-
// Punkte wie "。" und unsichtbare Zeichen werden abgebildet, ungültige Namen
// abgelehnt. Die übertragene Form ist die heutige (nicht-transitionale).
// Zeichen wie "ß" oder "ς" ergeben in der älteren, transitionalen Lesart eine
// andere Domain; für die Prüfung auf interne Domains zählen beide Lesarten.
//
// Wie in Browsern sind "_" und "--" an Stelle 3 und 4 erlaubt: Hosts wie
// "my_site.example.com" oder "r4---sn-abc.example.com" gibt es wirklich.
// Welche ASCII-Zeichen gelten, prüft danach reDomain.
var (
	idnaLookup       = newProfile(false)
	idnaTransitional = newProfile(true)
)

func newProfile(transitional bool) *idna.Profile {
	return idna.New(idna.MapForLookup(), idna.BidiRule(), idna.Transitional(transitional),
		idna.StrictDomainName(false), idna.CheckHyphens(false))
}

// toASCII liefert die übertragene Form eines Hostnamens ohne abschließenden Punkt.
func toASCII(host string) (string, error) {
	a, err := idnaLookup.ToASCII(host)
	return strings.TrimSuffix(a, "."), err
}

// altASCII liefert die transitionale Lesart, oder "" wenn sie nicht gilt.
func altASCII(host string) string {
	a, err := idnaTransitional.ToASCII(host)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(a, ".")
}
