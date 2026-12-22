package ioc

import (
	"strings"
	"testing"
)

// 1.7.0: Hostnamen werden nach UTS 46 normalisiert (golang.org/x/net/idna).
// Gleichwertige Schreibweisen einer internen Domain sind intern, auf allen
// Eingabewegen und unabhängig davon, wie die Domain konfiguriert ist.
func TestUTS46InternalEquivalents(t *testing.T) {
	opt := Options{InternalDomains: []string{"firma.de", "faß.example.org", "münchen.example.net"}}
	hosts := []string{
		"intranet.firma.de", "INTRANET.FIRMA.DE", "intranet.firma.de.", "firma.de",
		"intranet.\uff46\uff49\uff52\uff4d\uff41.de",                     // Vollbreite
		"intranet.\uff26\uff29\uff32\uff2d\uff21.de",                     // Vollbreite groß
		"intranet.\ufb01rma.de",                                          // Ligatur fi
		"intranet.\U0001d41f\U0001d422\U0001d42b\U0001d426\U0001d41a.de", // Mathe-Fett
		"intranet.fir\u00adma.de",                                        // weicher Trennstrich
		"intranet.firma\u200b.de",                                        // Leerzeichen ohne Breite
		"intranet.fir\u034fma.de",                                        // Combining Grapheme Joiner
		"intranet\u3002firma\u3002de",                                    // ideografischer Punkt
		"intranet\uff0efirma\uff0ede",                                    // Vollbreit-Punkt
		"intranet\uff61firma\uff61de",                                    // Halbbreit-Punkt
		"intranet.firma.de\u3002",                                        // abschließender Unicode-Punkt
		"vpn.fass.example.org",                                           // ß transitional
		"vpn.xn--fa-hia.example.org",                                     // ß nicht-transitional
		"vpn.FASS.example.org",
		"vpn.xn--mnchen-3ya.example.net", "vpn.MÜNCHEN.example.net", "vpn.mu\u0308nchen.example.net", // NFC/NFD
	}
	for _, h := range hosts {
		for _, in := range []string{h, "https://" + h + "/login?x=1", "hxxps://" + strings.ReplaceAll(h, ".", "[.]") + "/x", "user@" + h} {
			got, ok := Classify(in, opt)
			if ok && !got.Internal {
				t.Errorf("%q: extern als %q", in, got.Value)
			}
		}
	}
}

// Konfigurierte interne Domains werden genauso normalisiert wie Eingaben.
func TestUTS46ConfiguredForms(t *testing.T) {
	for _, entry := range []string{
		"firma.de", "FIRMA.DE", "firma.de.", "*.firma.de", "*.FIRMA.de.", " firma.de ",
		"https://Firma.DE/intranet", "\uff46\uff49\uff52\uff4d\uff41.de", "firma\u3002de", "*\uff0efirma\uff0ede",
	} {
		opt := Options{InternalDomains: []string{entry}}
		for _, in := range []string{"firma.de", "a.b.firma.de", "https://x.firma.de/", "intranet.fir\u00adma.de"} {
			if got, ok := Classify(in, opt); !ok || !got.Internal {
				t.Errorf("Eintrag %q, Eingabe %q: ok=%v intern=%v", entry, in, ok, got.Internal)
			}
		}
		// Fremde Domains mit gleichem Ende sind nicht intern
		if got, _ := Classify("notfirma.de", opt); got.Internal {
			t.Errorf("Eintrag %q: notfirma.de gilt als intern", entry)
		}
	}
}

// Ungültige Namen werden nicht erkannt und gehen an keinen Dienst.
func TestUTS46InvalidRejected(t *testing.T) {
	for _, in := range []string{
		"a..firma.de", "firma..de", ".firma.de",
		"\u05d0a.example.com", // gemischte Schreibrichtung (Bidi-Regel)
		"xn--a.example.com",   // ungültiges Punycode
		"intra net.firma.de",
		strings.Repeat("a", 64) + ".com",
		"https://" + strings.Repeat("b", 64) + ".com/",
	} {
		if got, ok := Classify(in, Options{}); ok {
			t.Errorf("%q erkannt als %q (%s)", in, got.Value, got.Type)
		}
	}
}

// Gegenproben: echte internationale Domains bleiben prüfbar und unverändert.
func TestUTS46ExternalIDN(t *testing.T) {
	for in, want := range map[string]string{
		"bücher.example.com":          "xn--bcher-kva.example.com",
		"BÜCHER.example.com":          "xn--bcher-kva.example.com",
		"straße.de":                   "xn--strae-oqa.de",
		"例え.jp":                       "xn--r8jz45g.jp",
		"xn--r8jz45g.jp":              "xn--r8jz45g.jp",
		"https://Münster.de/Pfad?Q=1": "https://xn--mnster-3ya.de/Pfad?Q=1",
	} {
		got, ok := Classify(in, Options{AllowDocumentation: true})
		if !ok || got.Value != want || got.Internal {
			t.Errorf("%q: ok=%v %q intern=%v", in, ok, got.Value, got.Internal)
		}
	}
}

// Bekannte Grenze: Homoglyphen aus anderen Schriften (kyrillisches "і" statt
// "i") sind nach UTS 46 eine andere Domain und erreichen den internen Host
// nicht. Sie gelten deshalb als extern; das ist dokumentiert.
func TestUTS46HomoglyphIsDifferentDomain(t *testing.T) {
	got, ok := Classify("f\u0456rma.de", Options{InternalDomains: []string{"firma.de"}})
	if !ok || got.Internal || !strings.HasPrefix(got.Value, "xn--") {
		t.Errorf("%+v", got)
	}
}

// 1.7.1: Unterstriche und "--" an Stelle 3 und 4 kommen in echten Hostnamen
// vor und dürfen nicht als "nicht erkannt" enden (Fehler in 1.7.0).
func TestUnderscoreAndHyphenHosts(t *testing.T) {
	opt := Options{AllowDocumentation: true, InternalDomains: []string{"firma.de", "my_corp.example.org"}}
	for in, want := range map[string]string{
		"my_site.example.com":                  "my_site.example.com",
		"https://my_site.example.com/login":    "https://my_site.example.com/login",
		"_dmarc.example.com":                   "_dmarc.example.com",
		"ab--cd.example.com":                   "ab--cd.example.com",
		"https://r4---sn-abc.example.com/x":    "https://r4---sn-abc.example.com/x",
		"\uff4d\uff59\uff3f\uff53.example.com": "my_s.example.com", // Vollbreite samt Unterstrich
	} {
		got, ok := Classify(in, opt)
		if !ok || got.Value != want || got.Internal {
			t.Errorf("%q: ok=%v %q intern=%v", in, ok, got.Value, got.Internal)
		}
	}
	for _, in := range []string{"my_host.firma.de", "r4---x.firma.de", "a_b.fir\u00adma.de", "vpn.my_corp.example.org", "https://my_host.firma.de/x"} {
		if got, ok := Classify(in, opt); !ok || !got.Internal {
			t.Errorf("%q: ok=%v intern=%v", in, ok, got.Internal)
		}
	}
	// Andere ASCII-Zeichen bleiben ungültig, auch wenn sie erst durch die
	// Umwandlung entstehen.
	for _, in := range []string{"-a.example.com", "a-.example.com", "a!b.example.com", "a\uff0fb.example.com", "a\uff20b.example.com", "a\uff1ab.example.com"} {
		if got, ok := Classify(in, opt); ok && got.Type == Domain && got.Value != "b.example.com" {
			t.Errorf("%q erkannt als %q", in, got.Value)
		}
	}
}
