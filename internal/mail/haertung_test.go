package mail

import (
	"strings"
	"testing"
	"time"
)

func parseStr(t *testing.T, s string) *Report {
	t.Helper()
	r, err := Parse([]byte(strings.ReplaceAll(s, "\n", "\r\n")), testOpt, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

const mailBody = "From: a@absender.example\nTo: b@firma.de\nSubject: Test\nContent-Type: text/plain\n\nHallo\n"

func TestAuthOnlyTopHeaderUnverified(t *testing.T) {
	cases := []struct {
		name, headers        string
		spf, dkim, dmarc, id string
		ignored              int
		found                bool
		ip                   string
	}{
		{"alles pass", "Authentication-Results: mx.firma.de; spf=pass smtp.mailfrom=absender.example; dkim=pass header.d=absender.example; dmarc=pass\n",
			"pass", "pass", "pass", "mx.firma.de", 0, true, ""},
		{"oben none, unten gefälschtes pass", "Authentication-Results: mx.firma.de; none\nAuthentication-Results: fake.example; spf=pass; dkim=pass; dmarc=pass\n",
			"", "", "", "mx.firma.de", 1, true, ""},
		{"Kommentar und Eigenschaft sind kein Ergebnis", "Authentication-Results: mx.firma.de; spf=fail (dmarc=pass laut Absender) smtp.mailfrom=x; dkim=none header.b=dmarc=pass\n",
			"fail", "none", "", "mx.firma.de", 0, true, ""},
		{"unbekanntes Ergebnis", "Authentication-Results: mx.firma.de; spf=bestanden; dkim/1=pass\n",
			"unbekannt", "pass", "", "mx.firma.de", 0, true, ""},
		{"mehrere DKIM, ein pass", "Authentication-Results: mx.firma.de; dkim=fail header.d=a; dkim=pass header.d=b; dmarc=fail\n",
			"", "pass", "fail", "mx.firma.de", 0, true, ""},
		{"kein Ergebnis-Header", "Received: from unbekannt.example ([93.184.216.9])\n",
			"", "", "", "", 0, false, "93.184.216.9"},
		{"nur Received-SPF", "Received-SPF: Pass (mx: domain of x designates 93.184.216.7 as permitted sender) client-ip=93.184.216.7;\n",
			"pass", "", "", "", 0, true, "93.184.216.7"},
		{"Received-SPF wird ignoriert, wenn Authentication-Results da ist", "Authentication-Results: mx.firma.de; dkim=pass\nReceived-SPF: fail\n",
			"", "pass", "", "mx.firma.de", 0, true, ""},
	}
	for _, c := range cases {
		r := parseStr(t, c.headers+mailBody)
		a := r.Auth
		if a.Verified {
			t.Errorf("%s: darf nie als verifiziert gelten", c.name)
		}
		if a.Found != c.found || a.SPF != c.spf || a.DKIM != c.dkim || a.DMARC != c.dmarc || a.AuthservID != c.id || a.Ignored != c.ignored {
			t.Errorf("%s: %+v", c.name, a)
		}
		if c.ip != "" && r.SenderIP != c.ip {
			t.Errorf("%s: Absender-IP %q", c.name, r.SenderIP)
		}
		if c.ignored > 0 && !hasWarning(r, "auth_older") {
			t.Errorf("%s: Hinweis auf ältere Header fehlt", c.name)
		}
	}
}

func TestFirstIPKeepsIPv6(t *testing.T) {
	for in, want := range map[string]string{
		"client-ip=2001:db8::;":    "2001:db8::",
		"client-ip=2001:db8::1.":   "2001:db8::1",
		"client-ip=203.0.113.5.":   "203.0.113.5",
		"client-ip=203.0.113.5:":   "203.0.113.5",
		"client-ip=::ffff:1.2.3.4": "1.2.3.4",
		"client-ip=zz":             "",
	} {
		if got := firstIP(reSenderIP, in); got != want {
			t.Errorf("%s: %q, erwartet %q", in, got, want)
		}
	}
}

func TestMismatchEveryOccurrence(t *testing.T) {
	html := func(a, b string) string {
		return "From: a@absender.example\nSubject: x\nContent-Type: text/html\n\n" +
			`<a href="https://ziel.example/x">` + a + `</a> <a href="https://ziel.example/x">` + b + "</a>\n"
	}
	for _, order := range [][2]string{{"Details", "www.bank.example"}, {"www.bank.example", "Details"}, {"", "https://bank.example/login"}} {
		r := parseStr(t, html(order[0], order[1]))
		l := link(r, "https://ziel.example/x")
		if l == nil || !l.Mismatch || l.Count != 2 || !strings.Contains(l.Text, "bank.example") {
			t.Errorf("%q: %+v", order, l)
		}
	}
	// Über zwei MIME-Teile hinweg
	m := "From: a@absender.example\nSubject: x\nMIME-Version: 1.0\nContent-Type: multipart/alternative; boundary=b\n\n--b\nContent-Type: text/html\n\n<a href=\"https://ziel.example/x\">Details</a>\n--b\nContent-Type: text/html\n\n<a href=\"https://ziel.example/x\">bank.example</a>\n--b--\n"
	if l := link(parseStr(t, m), "https://ziel.example/x"); l == nil || !l.Mismatch {
		t.Errorf("MIME-Teile: %+v", l)
	}
	// Passender Text bleibt ohne Warnung
	if l := link(parseStr(t, html("ziel.example", "Details")), "https://ziel.example/x"); l == nil || l.Mismatch {
		t.Errorf("passender Text: %+v", l)
	}
}

func TestLongAttachmentNameKeepsExtension(t *testing.T) {
	name := strings.Repeat("a", 300) + ".pdf.exe"
	m := "From: a@absender.example\nSubject: x\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: text/plain\n\nHallo\n--b\nContent-Type: application/octet-stream\nContent-Disposition: attachment; filename=\"" + name + "\"\n\nMZ\n--b--\n"
	r := parseStr(t, m)
	if len(r.Attachments) != 1 {
		t.Fatalf("Anhänge: %+v", r.Attachments)
	}
	a := r.Attachments[0]
	if !a.Risky || len(a.Reasons) < 2 {
		t.Errorf("Endung am vollen Namen nicht erkannt: %+v", a.Reasons)
	}
	if n := len([]rune(a.Name)); n > maxNameShow || !strings.HasSuffix(a.Name, ".pdf.exe") {
		t.Errorf("Anzeige: %d Zeichen, %q", n, a.Name)
	}
}

func TestTextURLEnd(t *testing.T) {
	for in, want := range map[string]string{
		"https://de.wikipedia.org/wiki/Bank_(Begriffsklärung)": "https://de.wikipedia.org/wiki/Bank_(Begriffsklärung)",
		"(siehe https://a.example/x)":                          "https://a.example/x",
		"https://a.example/x.":                                 "https://a.example/x",
		"https://a.example/x?y=1,":                             "https://a.example/x?y=1",
	} {
		m := reTextURL.FindString(in)
		if got, _ := trimURLEnd(m); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestTrimURLEndLinear(t *testing.T) {
	// Vorher quadratisch: 40.000 Klammern brauchten 25 ms, 10 Mio. hätten
	// Minuten gedauert. Jetzt linear; die Grenze ist großzügig gegen
	// langsame Testmaschinen.
	for _, tail := range []string{")", ".", ").", "!?"} {
		s := "https://a.example/" + strings.Repeat(tail, 2_000_000)
		start := time.Now()
		got, rest := trimURLEnd(s)
		if d := time.Since(start); d > 500*time.Millisecond {
			t.Errorf("%q: %v", tail, d)
		}
		if got != "https://a.example/" || len(rest) != len(s)-len(got) {
			t.Errorf("%q: %q", tail, got)
		}
	}
	// Ganze Mail mit sehr langer Klammerfolge
	body := "From: a@b.example\r\nContent-Type: text/plain\r\n\r\nhttps://a.example/" + strings.Repeat(").", 1_000_000) + "\r\n"
	start := time.Now()
	if _, err := Parse([]byte(body), testOpt, DefaultLimits); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("Parse: %v", d)
	}
}

func TestTrimmedRestShown(t *testing.T) {
	r := parseStr(t, "From: a@absender.example\nSubject: x\nContent-Type: text/plain\n\nSiehe https://a.example/x?y=1! und (https://b.example/c).\n")
	if l := link(r, "https://a.example/x?y=1"); l == nil || l.Trimmed != "!" {
		t.Errorf("a: %+v", l)
	}
	if l := link(r, "https://b.example/c"); l == nil || l.Trimmed != ")." {
		t.Errorf("b: %+v", l)
	}
}

func TestAuthResultsRFC8601(t *testing.T) {
	cases := []struct {
		header, id       string
		spf, dkim, dmarc string
	}{
		{"mx.firma.de; spf = pass smtp.mailfrom=a; dkim =  pass; dmarc= fail", "mx.firma.de", "pass", "pass", "fail"},
		{`mx.firma.de; dkim=fail header.b="x;dmarc=pass"`, "mx.firma.de", "", "fail", ""},
		{`mx.firma.de; dkim=fail header.s="a(b"; dmarc=pass`, "mx.firma.de", "", "fail", "pass"},
		{`mx.firma.de; dkim=fail header.s="a\"b;dmarc=pass"; spf=none`, "mx.firma.de", "none", "fail", ""},
		{`mx.firma.de; spf=fail (verschachtelt (dmarc=pass) ; dkim=pass) smtp.mailfrom=a; dmarc=fail`, "mx.firma.de", "fail", "", "fail"},
		{`mx.firma.de; spf=fail (Kommentar mit \) dmarc=pass); dmarc=fail`, "mx.firma.de", "fail", "", "fail"},
		{`"mx;firma"; spf=pass`, "mx;firma", "pass", "", ""},
		{"mx.firma.de 1; SPF=PASS; DKIM/1=Pass", "mx.firma.de", "pass", "pass", ""},
		{"mx.firma.de; none", "mx.firma.de", "", "", ""},
		{"mx.firma.de;\r\n\tspf=pass\r\n\tsmtp.mailfrom=a;\r\n\tdmarc=pass", "mx.firma.de", "pass", "", "pass"},
		{`mx.firma.de; spf=pass (offener Kommentar; dmarc=pass`, "mx.firma.de", "pass", "", ""},
	}
	for _, c := range cases {
		id, r := parseAuthResults(c.header)
		if id != c.id || r["spf"] != c.spf || r["dkim"] != c.dkim || r["dmarc"] != c.dmarc {
			t.Errorf("%s\n  -> %q %v", c.header, id, r)
		}
	}
	// Linear auch bei sehr langem Header
	h := "mx.firma.de; spf=pass " + strings.Repeat(`("\;`, 500_000)
	start := time.Now()
	parseAuthResults(h)
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Errorf("langer Header: %v", d)
	}
}

func TestVeryLongNameKeepsExtension(t *testing.T) {
	name := strings.Repeat("b", 6000) + ".pdf.exe"
	m := "From: a@absender.example\nSubject: x\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: text/plain\n\nHallo\n--b\nContent-Type: application/octet-stream\nContent-Disposition: attachment; filename=\"" + name + "\"\n\nMZ\n--b--\n"
	a := parseStr(t, m).Attachments
	if len(a) != 1 || !a[0].Risky || len(a[0].Reasons) < 2 || !strings.HasSuffix(a[0].Name, ".pdf.exe") {
		t.Errorf("%+v", a)
	}
}

// Befund 3: Das Kürzen eines IP-Kandidaten war quadratisch. Die Suche mit
// regexp ist garantiert linear, danach darf nur noch ein fester, kleiner
// Aufwand kommen. Verglichen wird deshalb mit der Suche allein, auf derselben
// Eingabe und direkt nacheinander: Rechner und Race-Detector bremsen beide
// Seiten gleich. Erwartet ist Faktor 1, mit dem alten Fehler gemessen: 7 mit
// Race-Detector, über 100 ohne.
// Eine kurze Störung trifft nicht alle Versuche, ein echter Fehler schon.
func TestFirstIPLinear(t *testing.T) {
	for _, tail := range []string{":", ".", ":.", "1:"} {
		v := "client-ip=1" + strings.Repeat(tail, 400_000/len(tail))
		var search, total time.Duration
		ok := false
		for i := 0; i < 5 && !ok; i++ {
			start := time.Now()
			reSenderIP.FindStringSubmatch(v)
			search = time.Since(start)
			start = time.Now()
			firstIP(reSenderIP, v)
			total = time.Since(start)
			ok = total <= 3*search
		}
		if !ok {
			t.Errorf("%q: Suche allein %v, mit Kürzen %v (nicht linear)", tail, search, total)
		}
	}
	// Ganze Mail mit sehr langem Kandidaten im Authentication-Results
	m := "From: a@b.example\r\nAuthentication-Results: mx; spf=pass (client-ip=1" + strings.Repeat(":", 2_000_000) + ")\r\n\r\nhi\r\n"
	if _, err := Parse([]byte(m), testOpt, DefaultLimits); err != nil {
		t.Fatal(err)
	}
	// Gültige Adressen weiterhin erkannt, auch die längste IPv6-Schreibweise
	for in, want := range map[string]string{
		"client-ip=0000:0000:0000:0000:0000:ffff:255.255.255.255": "255.255.255.255",
		"client-ip=2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff.":       "2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff",
		"client-ip=93.184.216.34;":                                "93.184.216.34",
	} {
		if got := firstIP(reSenderIP, in); got != want {
			t.Errorf("%s: %q", in, got)
		}
	}
}

func TestMultipleFromWarning(t *testing.T) {
	for _, m := range []string{
		"From: a@bank.example\nFrom: b@bank.example\nSubject: x\n\nhi\n",
		"From: a@bank.example, b@evil.example\nSubject: x\n\nhi\n",
	} {
		if r := parseStr(t, m); !hasWarning(r, "multiple_from") {
			t.Errorf("keine Warnung: %q", m)
		}
	}
	if r := parseStr(t, "From: a@bank.example\nSubject: x\n\nhi\n"); hasWarning(r, "multiple_from") {
		t.Error("Warnung bei einem From")
	}
}

// Befund 1: Links mit verfremdeter Domain gehen nicht nach außen (sie
// werden nach UTS 46 normalisiert und als intern erkannt), eine Warnung
// erscheint (einmal, auch bei vielen solchen Links).
func TestObfuscatedLinkWarning(t *testing.T) {
	r := parseStr(t, "From: a@b.example\nSubject: x\nContent-Type: text/html; charset=utf-8\n\n"+
		`<a href="https://intranet.fir`+"\u00ad"+`ma.de/login">x</a> <a href="https://intranet.`+"\uff46\uff49\uff52\uff4d\uff41"+`.de/">y</a> <a href="https://normal.example/">z</a>`+"\n")
	n := 0
	for _, w := range r.Warnings {
		if w.Code == "obfuscated_link" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("Warnungen: %d", n)
	}
	// Nach UTS 46 sind beide Links intranet.firma.de, also intern: nur lokale
	// Listen, nie ein externer Dienst.
	for _, v := range r.Values {
		if strings.Contains(v.Value, "xn--") || (strings.Contains(v.Value, "firma") && !v.Internal) {
			t.Errorf("verfremdete Domain als externer Prüfwert: %q", v.Value)
		}
	}
	if link(r, "https://normal.example/") == nil {
		t.Error("normaler Link fehlt")
	}
}

// 1.7.0: Exchange Online schreibt Authentication-Results ohne authserv-id.
// Das SPF-Ergebnis ging verloren und "spf=pass" erschien als Server.
func TestAuthResultsMicrosoft(t *testing.T) {
	for _, c := range []struct {
		h, id, spf, dkim, dmarc, comp string
	}{
		{"spf=pass (sender IP is 54.240.4.12) smtp.mailfrom=bounces.amazon.de; dkim=pass (signature was verified) header.d=amazon.de;dkim=pass (signature was verified) header.d=amazonses.com;dmarc=pass action=none header.from=amazon.de;compauth=pass reason=100", "", "pass", "pass", "pass", "pass"},
		{"spf=fail (sender IP is 203.0.113.9) smtp.mailfrom=evil.example; dkim=none (message not signed) header.d=none;dmarc=fail action=quarantine header.from=bank.example;compauth=fail reason=000", "", "fail", "none", "fail", "fail"},
		{"spf = softfail smtp.mailfrom=x.example; compauth=softpass reason=201", "", "softfail", "", "", "softpass"},
		{"mx.firma.de; spf=pass; compauth=pass", "mx.firma.de", "pass", "", "", "pass"},
		{"mx.firma.de 1; dkim=pass", "mx.firma.de", "", "pass", "", ""},
	} {
		id, r := parseAuthResults(c.h)
		if id != c.id || r["spf"] != c.spf || r["dkim"] != c.dkim || r["dmarc"] != c.dmarc || r["compauth"] != c.comp {
			t.Errorf("%s\n -> id=%q %v", c.h, id, r)
		}
	}
	rep := parseStr(t, "Authentication-Results: spf=pass (sender IP is 54.240.4.12) smtp.mailfrom=amazon.de; dkim=pass header.d=amazon.de;dmarc=pass action=none header.from=amazon.de;compauth=pass reason=100\nFrom: a@amazon.de\nSubject: x\n\nhi\n")
	if rep.Auth.SPF != "pass" || rep.Auth.CompAuth != "pass" || rep.Auth.AuthservID != "" || rep.SenderIP != "54.240.4.12" {
		t.Errorf("Bericht: %+v ip=%s", rep.Auth, rep.SenderIP)
	}
}

// 1.7.1: Links zu Hosts mit Unterstrich oder "--" an Stelle 3 und 4 fehlten in
// 1.7.0 in der Mail-Karte und in den Prüfwerten.
func TestLinksWithUnderscoreHosts(t *testing.T) {
	rep := parseStr(t, "From: a@firma.de\nSubject: x\n\nhttps://my_site.example.com/login\nhttps://r4---sn-abc.example.com/x\n")
	if len(rep.Links) != 2 {
		t.Fatalf("Links: %+v", rep.Links)
	}
	hosts := map[string]bool{}
	for _, v := range rep.Values {
		hosts[v.Value] = true
	}
	if !hosts["my_site.example.com"] || !hosts["r4---sn-abc.example.com"] {
		t.Errorf("Prüfwerte: %+v", rep.Values)
	}
}
