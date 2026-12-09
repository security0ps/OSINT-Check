package ioc

import "testing"

// Befund 1: Unsichtbare Zeichen und verfremdete Buchstaben im Domainteil
// umgingen den Filter für interne Domains. Solche Hosts werden jetzt nie als
// externer Wert erkannt (also nie an Dienste gesendet).
func TestObfuscatedHostsNeverExternal(t *testing.T) {
	opt := Options{InternalDomains: []string{"firma.de"}}
	for _, v := range []string{
		"intranet.fir\u00adma.de",                                        // weicher Trennstrich
		"intranet.firma\u200b.de",                                        // Leerzeichen ohne Breite
		"intranet.firma\u2060.de",                                        // Wortverbinder
		"intranet.fir\ufe0fma.de",                                        // Variantenwähler
		"intranet.fir\u034fma.de",                                        // Combining Grapheme Joiner
		"intranet.firma\ufeff.de",                                        // BOM
		"intranet.\uff46\uff49\uff52\uff4d\uff41.de",                     // Vollbreite
		"intranet.\ufb01rma.de",                                          // Ligatur fi
		"intranet.\U0001d41f\U0001d422\U0001d42b\U0001d426\U0001d41a.de", // Mathe-Fett
		"intranet.\u24d5irma.de",                                         // umrandetes f
		"intranet\u3002firma\u3002de",                                    // ideografischer Punkt
		"https://vpn.fir\u00adma.de/login",
		"hxxps://vpn[.]fir\u00adma[.]de/x",
		"user@intranet.fir\u00adma.de",
	} {
		if in, ok := Classify(v, opt); ok && !in.Internal {
			t.Errorf("%q wäre extern: %q", v, in.Value)
		}
	}
	// Gegenproben: echte IDN und normale Domains bleiben prüfbar
	for v, want := range map[string]string{
		"bücher.example":     "xn--bcher-kva.example",
		"https://müller.de/": "https://xn--mller-kva.de/",
		"intranet.firma.de":  "intranet.firma.de",
		"\u4f8b\u3048.jp":    "xn--r8jz45g.jp",
	} {
		in, ok := Classify(v, opt)
		if !ok || in.Value != want {
			t.Errorf("%q: ok=%v %q", v, ok, in.Value)
		}
	}
	if in, _ := Classify("intranet.firma.de", opt); !in.Internal {
		t.Error("intranet.firma.de muss intern sein")
	}
}
