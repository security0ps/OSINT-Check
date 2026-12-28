package mail

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"osint-check/internal/ioc"
)

var testOpt = ioc.Options{InternalDomains: []string{"firma.de"}}

func load(t *testing.T, name string) *Report {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Parse(b, testOpt, DefaultLimits)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return r
}

func hasWarning(r *Report, code string) bool {
	for _, w := range r.Warnings {
		if w.Code == code {
			return true
		}
	}
	return false
}

func value(r *Report, v string) *Value {
	for i := range r.Values {
		if r.Values[i].Value == v {
			return &r.Values[i]
		}
	}
	return nil
}

func link(r *Report, url string) *Link {
	for i := range r.Links {
		if r.Links[i].URL == url {
			return &r.Links[i]
		}
	}
	return nil
}

func TestPhishingHeaders(t *testing.T) {
	r := load(t, "phishing.eml")
	if r.Subject != "Konto gesperrt – bitte bestätigen" {
		t.Errorf("Betreff: %q", r.Subject)
	}
	if r.FromAddress != "service@paypal.com" || r.FromName != "PayPal Service" || r.FromDomain != "paypal.com" {
		t.Errorf("Absender: %+v", r)
	}
	// Nur der oberste Eintrag zählt, der untere ist vom Absender gefälscht.
	if r.Auth.SPF != "fail" || r.Auth.DKIM != "none" || r.Auth.DMARC != "fail" {
		t.Errorf("Auth: %+v", r.Auth)
	}
	if r.SenderIP != "185.220.101.7" {
		t.Errorf("einliefernde IP: %q", r.SenderIP)
	}
	for _, code := range []string{"reply_to_mismatch", "return_path_mismatch", "auth_fail", "personal_link"} {
		if !hasWarning(r, code) {
			t.Errorf("Warnung %s fehlt", code)
		}
	}
	// Mailadresse im Text ist kein Link, interne Links bleiben intern.
	if l := link(r, "https://intranet.firma.de/x"); l == nil || !l.Internal {
		t.Errorf("interner Link: %+v", l)
	}
	if l := link(r, "https://paypal-hilfe-center.com/login?email=noah%40firma.de"); l == nil || !l.Personal {
		t.Errorf("Link mit Mailadresse: %+v", l)
	}
	if v := value(r, "paypal-hilfe-center.com"); v == nil || !v.Default || !strings.Contains(v.Origin, "Antwortadresse") || !strings.Contains(v.Origin, "Link") {
		t.Errorf("Domain aus Antwortadresse und Link: %+v", v)
	}
	if v := value(r, "185.220.101.7"); v == nil || !v.Default {
		t.Errorf("einliefernde IP als Prüfwert: %+v", v)
	}
	for _, v := range r.Values {
		if v.Type == "url" && v.Default {
			t.Errorf("vollständige URL vorausgewählt: %s", v.Value)
		}
	}
}

func TestHTMLLinks(t *testing.T) {
	r := load(t, "html.eml")
	if r.Subject != "Ihre Rechnung – Dezember €" || r.FromName != "Müller Versand" {
		t.Errorf("Zeichensätze: %q / %q", r.Subject, r.FromName)
	}
	if r.SenderIP != "2a01:4f8:c0c:1::7" || r.SenderIPSource != "Received" {
		t.Errorf("einliefernde IP: %q %q", r.SenderIP, r.SenderIPSource)
	}
	l := link(r, "https://paypa1-secure-login.com/verify?id=42")
	if l == nil || !l.Mismatch || l.Count != 3 || l.Text != "https://www.paypal.com/signin" {
		t.Errorf("getarnter Link: %+v", l)
	}
	if l := link(r, "https://www.firma.de/impressum"); l == nil || l.Mismatch {
		t.Errorf("Linktext mit gleicher Domain gilt als Täuschung: %+v", l)
	}
	share := link(r, "https://www.dropbox.com/scl/fi/abc123/Rechnung.pdf?rlkey=xyz&dl=0")
	if share == nil || !share.Share {
		t.Fatalf("Freigabelink: %+v", share)
	}
	if v := value(r, "www.dropbox.com"); v == nil || v.Default {
		t.Errorf("Domain eines Freigabedienstes vorausgewählt: %+v", v)
	}
	for _, want := range []string{"https://collect-data.net/post.php", "https://redirect-here.org/r"} {
		if link(r, want) == nil {
			t.Errorf("Formular oder Weiterleitung fehlt: %s", want)
		}
	}
	for _, l := range r.Links {
		if strings.Contains(l.URL, "tracking.") || strings.HasPrefix(l.URL, "mailto") || strings.HasPrefix(l.URL, "javascript") {
			t.Errorf("unerwünschter Link: %s", l.URL)
		}
	}
	for _, code := range []string{"link_mismatch", "share_link"} {
		if !hasWarning(r, code) {
			t.Errorf("Warnung %s fehlt", code)
		}
	}
	if hasWarning(r, "auth_fail") || hasWarning(r, "auth_missing") {
		t.Error("bestandene Absenderprüfung als Problem gemeldet")
	}
}

func TestAttachments(t *testing.T) {
	r := load(t, "attachments.eml")
	byName := map[string]Attachment{}
	for _, a := range r.Attachments {
		byName[a.Name] = a
	}
	exe, ok := byName["rechnung.pdf.exe"]
	if !ok || !exe.Risky || len(exe.Reasons) != 2 || exe.SHA256 != "f95e6dc56d75508a4598e1bd9a1b395f83cf25b0e6400d066a5b68f3ba624541" {
		t.Errorf("doppelte Endung: %+v", exe)
	}
	if d, ok := byName["Übersicht.docx"]; !ok || len(d.Reasons) != 1 || d.Reasons[0] != reasonUnclear { // enthält nur Text, kein Dokument
		t.Errorf("Dateiname nach RFC 2231 oder Inhalt: %+v", d)
	}
	if h, ok := byName["login.html"]; !ok || !h.Risky {
		t.Errorf("HTML-Anhang: %+v", h)
	}
	if l := link(r, "http://steal-creds.ru/login.php"); l == nil || l.Origin != "Anhang login.html" {
		t.Errorf("Formular im HTML-Anhang: %+v", l)
	}
	if v, ok := byName["vertrag.pdf"]; !ok || v.Origin != "Weitergeleitete Mail" {
		t.Errorf("Anhang der weitergeleiteten Mail: %+v", v)
	}
	if l := link(r, "https://inner-link.net/a"); l == nil || l.Origin != "Weitergeleitete Mail" {
		t.Errorf("Link der weitergeleiteten Mail: %+v", l)
	}
	if _, ok := byName["original.eml"]; !ok {
		t.Error("weitergeleitete Mail fehlt als Anhang")
	}
	// Die interne Adresse aus den Received-Zeilen wird übersprungen.
	if r.SenderIP != "91.198.174.192" {
		t.Errorf("einliefernde IP: %q", r.SenderIP)
	}
	if !hasWarning(r, "auth_missing") || !hasWarning(r, "risky_attachment") {
		t.Errorf("Warnungen: %+v", r.Warnings)
	}
	// Hashes stehen vorne, damit sie bei mehr als 100 Werten nicht wegfallen.
	if len(r.Values) == 0 || r.Values[0].Type != "sha256" {
		t.Errorf("Reihenfolge der Prüfwerte: %+v", r.Values)
	}
}

func TestNotAMail(t *testing.T) {
	for _, data := range [][]byte{nil, []byte(""), []byte("nur Text\n"), []byte("\x00\x01\x02binär")} {
		if _, err := Parse(data, testOpt, DefaultLimits); !errors.Is(err, ErrNotMail) {
			t.Errorf("%q: %v", data, err)
		}
	}
	b, _ := os.ReadFile("testdata/kein-mail.eml")
	if _, err := Parse(b, testOpt, DefaultLimits); !errors.Is(err, ErrNotMail) {
		t.Errorf("kein-mail.eml: %v", err)
	}
}

func TestTooLarge(t *testing.T) {
	lim := DefaultLimits
	lim.MaxSize = 100
	if _, err := Parse(bytes.Repeat([]byte("a"), 101), testOpt, lim); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
}

// multipartMail baut eine Mail mit n Teilen oder n Ebenen.
func multipartMail(parts int) []byte {
	var b strings.Builder
	b.WriteString("From: a@b.de\r\nSubject: viele\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n")
	for i := 0; i < parts; i++ {
		fmt.Fprintf(&b, "--B\r\nContent-Type: text/plain\r\n\r\nhttps://host%d.com/\r\n", i)
	}
	b.WriteString("--B--\r\n")
	return []byte(b.String())
}

func nestedMail(depth int) []byte {
	var b strings.Builder
	b.WriteString("From: a@b.de\r\nSubject: tief\r\nContent-Type: multipart/mixed; boundary=B0\r\n\r\n")
	for i := 0; i < depth; i++ {
		fmt.Fprintf(&b, "--B%d\r\nContent-Type: multipart/mixed; boundary=B%d\r\n\r\n", i, i+1)
	}
	fmt.Fprintf(&b, "--B%d\r\nContent-Type: text/plain\r\n\r\nhttps://ganz-innen.com/\r\n", depth)
	for i := depth; i >= 0; i-- {
		fmt.Fprintf(&b, "--B%d--\r\n", i)
	}
	return []byte(b.String())
}

func TestLimits(t *testing.T) {
	r, err := Parse(multipartMail(1000), testOpt, DefaultLimits)
	if err != nil || len(r.Notes) == 0 || len(r.Links) >= 1000 {
		t.Fatalf("Teile-Grenze: %v, %d Links, Hinweise %v", err, len(r.Links), r.Notes)
	}
	r, err = Parse(nestedMail(50), testOpt, DefaultLimits)
	if err != nil || len(r.Notes) == 0 || link(r, "https://ganz-innen.com/") != nil {
		t.Fatalf("Tiefen-Grenze: %v, Hinweise %v", err, r.Notes)
	}
	lim := DefaultLimits
	lim.MaxLinks = 5
	r, _ = Parse(multipartMail(20), testOpt, lim)
	if len(r.Links) != 5 || len(r.Notes) == 0 {
		t.Fatalf("Link-Grenze: %d Links", len(r.Links))
	}
	// Ein großer Base64-Anhang über dem Budget für dekodierte Daten.
	lim = DefaultLimits
	lim.MaxDecoded = 1000
	big := "From: a@b.de\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: application/octet-stream; name=x.bin\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		strings.Repeat("QUFBQUFBQUFBQUFB\r\n", 200) + "--B--\r\n"
	r, err = Parse([]byte(big), testOpt, lim)
	if err != nil || len(r.Attachments) != 0 || len(r.Notes) == 0 {
		t.Fatalf("Budget für dekodierte Daten: %v %+v", err, r)
	}
}

func TestPathologicalInputIsFast(t *testing.T) {
	// Viele Kopfzeilen, endlose Zeilen und kaputte Kodierungen dürfen den
	// Parser nicht ausbremsen.
	var b strings.Builder
	for i := 0; i < 20000; i++ {
		b.WriteString("Received: from x [1.2.3.4]\r\n")
	}
	b.WriteString("From: a@b.de\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\n")
	b.WriteString(strings.Repeat("!!!!", 100000))
	start := time.Now()
	if _, err := Parse([]byte(b.String()), testOpt, DefaultLimits); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("zu langsam: %v", d)
	}
}

func TestCharsets(t *testing.T) {
	cases := map[string][2]string{
		"windows-1252": {"\x80 \x93x\x94 \xe4", "€ “x” ä"},
		"iso-8859-1":   {"Gr\xfc\xdfe", "Grüße"},
		"iso-8859-15":  {"\xa4", "€"},
		"utf-8":        {"Grüße", "Grüße"},
		"unbekannt":    {"ok\xff", "ok�"},
	}
	for cs, c := range cases {
		if got := toUTF8([]byte(c[0]), cs); got != c[1] {
			t.Errorf("%s: %q, erwartet %q", cs, got, c[1])
		}
	}
}

func TestDangerousNamesAreCleaned(t *testing.T) {
	mail := "From: a@b.de\r\nSubject: =?utf-8?B?" + "VGVzdOKArmZkcC5leGU=" + "?=\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n" +
		"--B\r\nContent-Type: application/octet-stream; name=\"rechnung\u202efdp.exe\"\r\nContent-Disposition: attachment\r\n\r\nx\r\n--B--\r\n"
	r, err := Parse([]byte(mail), testOpt, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(r.Subject, '\u202e') {
		t.Errorf("Richtungszeichen im Betreff: %q", r.Subject)
	}
	if len(r.Attachments) != 1 || len(r.Attachments[0].Reasons) != 2 || strings.ContainsRune(r.Attachments[0].Name, '\u202e') {
		t.Errorf("Anhang mit Richtungszeichen: %+v", r.Attachments)
	}
}

func FuzzParse(f *testing.F) {
	for _, name := range []string{"phishing.eml", "html.eml", "attachments.eml", "kein-mail.eml"} {
		b, err := os.ReadFile("testdata/" + name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add(multipartMail(3))
	f.Add(nestedMail(3))
	lim := DefaultLimits
	lim.MaxSize = 1 << 20
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Parse(data, testOpt, lim)
		if err != nil {
			return
		}
		if len(r.Links) > lim.MaxLinks || len(r.Attachments) > lim.MaxParts {
			t.Fatalf("Grenzen überschritten: %d Links, %d Anhänge", len(r.Links), len(r.Attachments))
		}
		for _, v := range r.Values {
			if v.Type == "url" && v.Default {
				t.Fatalf("URL vorausgewählt: %s", v.Value)
			}
			if v.Type == "url" && !strings.HasPrefix(v.Origin, "Link") {
				t.Fatalf("URL aus Kopfzeile: %+v", v)
			}
		}
	})
}
