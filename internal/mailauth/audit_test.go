package mailauth

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Befund 2: Die Headersuche der DKIM-Prüfung war quadratisch (263 KB → 7 s).
func TestDKIMHeaderSearchLinear(t *testing.T) {
	k := newKey(t)
	signed := sign(t, msg, "bank.example", k)
	reH := regexp.MustCompile(`([; \t])h=([^;]*);`)
	dns := fakeDNS{"s1._domainkey.bank.example": k.txt}.lookup
	headers := func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "X-%d: y\r\n", i)
		}
		return b.String()
	}
	// 100.000 Header (~1,2 MB) und h= an der Grenze von 200 Einträgen
	data := headers(100_000) + reH.ReplaceAllString(signed, "${1}h="+strings.Repeat("x:", 190)+"$2;")
	start := time.Now()
	r := Check(context.Background(), []byte(data), "bank.example", dns)
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("100.000 Header: %v", d)
	}
	if len(r.DKIM) != 1 || r.DKIM[0].Result != "fail" {
		t.Errorf("geänderte h=-Liste muss die Signatur ungültig machen: %+v", r.DKIM)
	}
	// Angriff aus dem Bericht: 20.000 Einträge in h= → sofort "nicht prüfbar"
	data = headers(20_000) + reH.ReplaceAllString(signed, "${1}h="+strings.Repeat("x:", 20_000)+"$2;")
	start = time.Now()
	r = Check(context.Background(), []byte(data), "bank.example", dns)
	if d := time.Since(start); d > time.Second {
		t.Errorf("20.000 h=-Einträge: %v", d)
	}
	if len(r.DKIM) != 1 || r.DKIM[0].Result != "permerror" || !strings.Contains(r.DKIM[0].Detail, "too many") {
		t.Errorf("zu viele h=-Einträge: %+v", r.DKIM)
	}
	// Viele Header, normale Signatur: weiterhin gültig
	data = headers(50_000) + signed
	if r := Check(context.Background(), []byte(data), "bank.example", dns); r.Sender != SenderConfirmed {
		t.Errorf("gültige Signatur nach vielen Headern: %+v", r)
	}
}

// Befund 4: Ein zweiter, unsignierter From-Header ließ den angezeigten
// Absender bestätigt erscheinen.
func TestMultipleFromNeverConfirmed(t *testing.T) {
	k := newKey(t)
	dns := fakeDNS{"s1._domainkey.bank.example": k.txt, "_dmarc.bank.example": "v=DMARC1; p=reject"}.lookup
	signed := sign(t, msg, "bank.example", k)
	for name, data := range map[string]string{
		"zweiter From oben":        "From: Bank Sicherheit <alarm@bank.example>\r\n" + signed,
		"zweiter From unten":       strings.Replace(signed, "\r\n\r\n", "\r\nFrom: alarm@bank.example\r\n\r\n", 1),
		"zwei Adressen in From":    sign(t, strings.Replace(msg, "From: Bank <service@bank.example>", "From: Bank <service@bank.example>, alarm@bank.example", 1), "bank.example", k),
		"klein geschriebenes from": "from: alarm@bank.example\r\n" + signed,
	} {
		r := Check(context.Background(), []byte(data), "bank.example", dns)
		if r.Sender == SenderConfirmed || !r.MultipleFrom {
			t.Errorf("%s: %s, multiple_from=%v", name, r.Sender, r.MultipleFrom)
		}
	}
	// Gegenprobe: ein From bleibt bestätigt
	if r := Check(context.Background(), []byte(signed), "bank.example", dns); r.Sender != SenderConfirmed || r.MultipleFrom {
		t.Errorf("ein From: %+v", r)
	}
}

// Befund 5: Ein nicht abrufbarer DMARC-Eintrag schwächte strict zu relaxed ab.
func TestDMARCUnavailableStaysStrict(t *testing.T) {
	k := newKey(t)
	sub := sign(t, msg, "mail.bank.example", k)
	exact := sign(t, msg, "bank.example", k)
	cases := []struct {
		name, data, dmarc, want string
	}{
		{"Subdomain, DMARC gestört", sub, "TEMP", SenderUnknown},
		{"Subdomain, DMARC strict", sub, "v=DMARC1; p=reject; adkim=s", SenderNotConfirmed},
		{"Subdomain, DMARC relaxed", sub, "v=DMARC1; p=reject", SenderConfirmed},
		{"Subdomain, kein DMARC (relaxed ist Standard)", sub, "", SenderConfirmed},
		{"exakte Domain, DMARC gestört", exact, "TEMP", SenderConfirmed},
	}
	for _, c := range cases {
		dns := fakeDNS{"s1._domainkey.mail.bank.example": k.txt, "s1._domainkey.bank.example": k.txt}
		if c.dmarc != "" {
			dns["_dmarc.bank.example"] = c.dmarc
		}
		if r := Check(context.Background(), []byte(c.data), "bank.example", dns.lookup); r.Sender != c.want {
			t.Errorf("%s: %s, erwartet %s (%+v)", c.name, r.Sender, c.want, r)
		}
	}
}

// Nachtrag zu Befund 4: Die Suche nach doppelten From-Feldern nutzte einen
// anderen Header-Leser als die Signaturprüfung. Ein ungültiger Header wie
// "X@Broken" beendete sie vorzeitig, ein zweiter From blieb unentdeckt.
func TestFromCheckSameParserAsDKIM(t *testing.T) {
	k := newKey(t)
	dns := fakeDNS{"s1._domainkey.bank.example": k.txt}.lookup
	signed := sign(t, msg, "bank.example", k)
	cases := []struct {
		name, data string
		multiple   bool
		headerErr  bool
	}{
		{"X@Broken vor dem Original", "From: Bank Sicherheit <alarm@bank.example>\r\nX@Broken: value\r\n" + signed, true, false},
		{"mehrere ungültige Namen", "X(y): 1\r\nFrom: alarm@bank.example\r\nX[z]: 2\r\nX\"q\": 3\r\n" + signed, true, false},
		{"Leerzeichen im Namen", "From: alarm@bank.example\r\nX Broken: value\r\n" + signed, true, false},
		{"From mit Leerzeichen vor dem Doppelpunkt", "From : alarm@bank.example\r\n" + signed, true, false},
		{"FROM groß", "FROM: alarm@bank.example\r\n" + signed, true, false},
		{"umgebrochenes From", "From:\r\n Bank Sicherheit\r\n <alarm@bank.example>\r\n" + signed, true, false},
		{"zwei Adressen, umgebrochen", strings.Replace(signed, "From: Bank <service@bank.example>", "From: Bank <service@bank.example>,\r\n alarm@bank.example", 1), true, false},
		{"nur LF", "From: alarm@bank.example\nX@Broken: v\n" + strings.ReplaceAll(signed, "\r\n", "\n"), true, false},
		{"Zeile ohne Doppelpunkt", "X-Ok: 1\r\nkaputt\r\n" + signed, false, true},
		{"kein Text, keine Leerzeile", strings.TrimSuffix(strings.SplitN(signed, "\r\n\r\n", 2)[0], "\r\n"), false, true},
		{"From nicht lesbar", strings.Replace(signed, "From: Bank <service@bank.example>", "From: Bank <service@", 1), false, true},
	}
	for _, c := range cases {
		r := Check(context.Background(), []byte(c.data), "bank.example", dns)
		// Ein nicht lesbarer Kopf darf auch schon die Signaturprüfung selbst
		// abbrechen (Error); entscheidend ist, dass nichts bestätigt wird.
		unreadable := r.HeaderError != "" || r.Error != ""
		if r.Sender == SenderConfirmed || r.MultipleFrom != c.multiple || unreadable != c.headerErr {
			t.Errorf("%s: %s multiple=%v headerErr=%q", c.name, r.Sender, r.MultipleFrom, r.HeaderError)
		}
	}
	// Gegenproben: normale Mails bleiben bestätigt, auch mit umgebrochenem
	// Anzeigenamen und mit nur LF
	for name, data := range map[string]string{
		"normal":                    signed,
		"nur LF":                    strings.ReplaceAll(signed, "\r\n", "\n"),
		"umgebrochener Anzeigename": sign(t, strings.Replace(msg, "From: Bank <service@bank.example>", "From: =?utf-8?q?Bank_M=C3=BCnchen?=\r\n <service@bank.example>", 1), "bank.example", k),
	} {
		if r := Check(context.Background(), []byte(data), "bank.example", dns); r.Sender != SenderConfirmed || r.HeaderError != "" {
			t.Errorf("Gegenprobe %s: %+v", name, r)
		}
	}
}

// 1.7.0: Passt nur der Text nicht mehr (z. B. aus Outlook gespeichert), die
// Kopfzeilen sind aber gültig signiert, lautet das Ergebnis "keine Aussage,
// Text verändert" statt "nicht bestätigt". Eine kopierte Signatur auf
// fremden Kopfzeilen bleibt ein Fehler mit Warnung.
func TestBodyChangedVersusForged(t *testing.T) {
	k := newKey(t)
	dns := fakeDNS{"s1._domainkey.bank.example": k.txt, "_dmarc.bank.example": "v=DMARC1; p=reject"}.lookup
	signed := sign(t, msg, "bank.example", k)
	sig := signed[:strings.Index(signed, "From:")] // nur der DKIM-Signature-Header
	cases := []struct {
		name, data  string
		sender      string
		bodyChanged bool
	}{
		{"nur Text verändert", strings.Replace(signed, "bitte zahlen.", "bitte jetzt hier zahlen: https://evil.example/", 1), SenderUnknown, true},
		{"Zeilenumbrüche anders (Outlook)", strings.Replace(signed, "Hallo,\r\nbitte", "Hallo, bitte", 1), SenderUnknown, true},
		{"Signatur auf fremde Mail kopiert", sig + strings.Replace(strings.Replace(msg, "Subject: Rechnung", "Subject: Konto gesperrt", 1), "bitte zahlen.", "Link: https://evil.example/", 1), SenderNotConfirmed, false},
		{"Signatur kopiert, nur From-Name geändert", sig + strings.Replace(msg, "From: Bank <", "From: Bank Sicherheit <", 1), SenderNotConfirmed, false},
		{"unverändert", signed, SenderConfirmed, false},
	}
	for _, c := range cases {
		r := Check(context.Background(), []byte(c.data), "bank.example", dns)
		if r.Sender != c.sender || r.BodyChanged != c.bodyChanged {
			t.Errorf("%s: %s body_changed=%v (%+v)", c.name, r.Sender, r.BodyChanged, r.DKIM)
		}
	}
	// Text verändert, aber Signatur einer fremden Domain: nicht bestätigt
	other := sign(t, msg, "evil.example", k)
	r := Check(context.Background(), []byte(strings.Replace(other, "bitte zahlen", "x", 1)), "bank.example", fakeDNS{"s1._domainkey.evil.example": k.txt}.lookup)
	if r.Sender != SenderNotConfirmed || r.BodyChanged {
		t.Errorf("fremde Domain, Text verändert: %+v", r)
	}
}

func TestExchangeOrigin(t *testing.T) {
	k := newKey(t)
	dns := fakeDNS{"s1._domainkey.bank.example": k.txt}.lookup
	signed := sign(t, msg, "bank.example", k)
	r := Check(context.Background(), []byte("X-MS-Exchange-Organization-AuthAs: Anonymous\r\n"+signed), "bank.example", dns)
	if !r.Exchange || r.Sender != SenderConfirmed {
		t.Errorf("mit Exchange-Header: %+v", r)
	}
	if r := Check(context.Background(), []byte(signed), "bank.example", dns); r.Exchange {
		t.Error("ohne Exchange-Header als Exchange erkannt")
	}
}
