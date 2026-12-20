package mailauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"net"
	"strings"
	"testing"
	"time"

	"osint-check/internal/thirdparty/msgauth/dkim"
)

// Alle Tests laufen ohne Netz: DNS wird durch eine Tabelle ersetzt.

type fakeDNS map[string]string

var errTemp = &net.DNSError{Err: "timeout", Name: "x", IsTimeout: true, IsTemporary: true}

func (f fakeDNS) lookup(ctx context.Context, name string) ([]string, error) {
	v, ok := f[name]
	switch {
	case !ok:
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	case v == "TEMP":
		return nil, errTemp
	case v == "SLOW":
		<-ctx.Done()
		return nil, &net.DNSError{Err: "timeout", Name: name, IsTimeout: true, IsTemporary: true}
	}
	return []string{v}, nil
}

const msg = "From: Bank <service@bank.example>\r\nTo: noah@firma.de\r\nSubject: Rechnung\r\nDate: Mon, 7 Dec 2026 10:00:00 +0000\r\nMessage-ID: <1@bank.example>\r\n\r\nHallo,\r\nbitte zahlen.\r\n"

type key struct {
	priv ed25519.PrivateKey
	txt  string
}

func newKey(t *testing.T) key {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key{priv, "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(pub)}
}

func sign(t *testing.T, m string, domain string, k key) string {
	t.Helper()
	var b bytes.Buffer
	err := dkim.Sign(&b, strings.NewReader(m), &dkim.SignOptions{Domain: domain, Selector: "s1", Signer: k.priv})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestCheck(t *testing.T) {
	k := newKey(t)
	other := newKey(t)
	signedBank := sign(t, msg, "bank.example", k)
	signedSub := sign(t, msg, "mail.bank.example", k)
	signedFake := sign(t, msg, "evil.example", k)
	signedTwice := sign(t, signedFake, "bank.example", k)

	cases := []struct {
		name   string
		data   string
		dns    fakeDNS
		sender string
		check  func(*Result) string
	}{
		{"gültig und passend", signedBank, fakeDNS{"s1._domainkey.bank.example": k.txt, "_dmarc.bank.example": "v=DMARC1; p=reject"}, SenderConfirmed,
			func(r *Result) string {
				if r.Policy != "reject" || len(r.DKIM) != 1 || r.DKIM[0].Result != "pass" || !r.DKIM[0].Aligned {
					return "erwartet pass, aligned, reject"
				}
				return ""
			}},
		{"Text verändert", strings.Replace(signedBank, "bitte zahlen", "bitte sofort zahlen", 1), fakeDNS{"s1._domainkey.bank.example": k.txt}, SenderUnknown,
			func(r *Result) string {
				if r.DKIM[0].Result != "fail" || !r.DKIM[0].BodyChanged || !r.BodyChanged {
					return "erwartet fail mit body_changed"
				}
				return ""
			}},
		{"Betreff verändert", strings.Replace(signedBank, "Subject: Rechnung", "Subject: Mahnung", 1), fakeDNS{"s1._domainkey.bank.example": k.txt}, SenderNotConfirmed, nil},
		{"falscher Schlüssel im DNS", signedBank, fakeDNS{"s1._domainkey.bank.example": other.txt}, SenderNotConfirmed, nil},
		{"gültig, aber fremde Domain signiert", signedFake, fakeDNS{"s1._domainkey.evil.example": k.txt}, SenderNotConfirmed,
			func(r *Result) string {
				if r.DKIM[0].Result != "pass" || r.DKIM[0].Aligned {
					return "erwartet pass, nicht aligned"
				}
				return ""
			}},
		{"Subdomain, relaxed", signedSub, fakeDNS{"s1._domainkey.mail.bank.example": k.txt, "_dmarc.bank.example": "v=DMARC1; p=quarantine"}, SenderConfirmed, nil},
		{"Subdomain, strict", signedSub, fakeDNS{"s1._domainkey.mail.bank.example": k.txt, "_dmarc.bank.example": "v=DMARC1; p=reject; adkim=s"}, SenderNotConfirmed,
			func(r *Result) string {
				if r.Alignment != "strict" {
					return "erwartet strict"
				}
				return ""
			}},
		{"zwei Signaturen, eine passt", signedTwice, fakeDNS{"s1._domainkey.bank.example": k.txt, "s1._domainkey.evil.example": k.txt}, SenderConfirmed,
			func(r *Result) string {
				if len(r.DKIM) != 2 {
					return "erwartet 2 Signaturen"
				}
				return ""
			}},
		{"keine Signatur", msg, fakeDNS{"_dmarc.bank.example": "v=DMARC1; p=none"}, SenderNotConfirmed,
			func(r *Result) string {
				if len(r.DKIM) != 0 || r.Policy != "none" {
					return "erwartet keine Signatur, p=none"
				}
				return ""
			}},
		{"Schlüssel fehlt im DNS", signedBank, fakeDNS{}, SenderNotConfirmed,
			func(r *Result) string {
				if r.DKIM[0].Result != "permerror" || r.PolicyError == "" {
					return "erwartet permerror und Hinweis ohne DMARC"
				}
				return ""
			}},
		{"DNS vorübergehend gestört", signedBank, fakeDNS{"s1._domainkey.bank.example": "TEMP", "_dmarc.bank.example": "TEMP"}, SenderUnknown,
			func(r *Result) string {
				if r.DKIM[0].Result != "temperror" || r.PolicyError == "" {
					return "erwartet temperror"
				}
				return ""
			}},
		{"Subdomain-Richtlinie sp", sign(t, strings.Replace(msg, "service@bank.example", "a@news.bank.example", 1), "news.bank.example", k),
			fakeDNS{"s1._domainkey.news.bank.example": k.txt, "_dmarc.bank.example": "v=DMARC1; p=reject; sp=quarantine"}, SenderConfirmed,
			func(r *Result) string {
				if r.Policy != "quarantine" || r.PolicyDomain != "bank.example" {
					return "erwartet sp=quarantine von bank.example"
				}
				return ""
			}},
	}
	for _, c := range cases {
		from := "bank.example"
		if strings.Contains(c.data, "From: Bank <a@news.bank.example>") {
			from = "news.bank.example"
		}
		r := Check(context.Background(), []byte(c.data), from, c.dns.lookup)
		if r.Sender != c.sender {
			t.Errorf("%s: Absender %q, erwartet %q (%+v)", c.name, r.Sender, c.sender, r)
			continue
		}
		if c.check != nil {
			if msg := c.check(r); msg != "" {
				t.Errorf("%s: %s (%+v)", c.name, msg, r)
			}
		}
	}
}

func TestRSA1024Accepted(t *testing.T) {
	// Viele Absender nutzen noch 1024-Bit-RSA für DKIM; das muss gehen.
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	var b bytes.Buffer
	if err := dkim.Sign(&b, strings.NewReader(msg), &dkim.SignOptions{Domain: "bank.example", Selector: "s1", Signer: priv}); err != nil {
		t.Fatal(err)
	}
	dns := fakeDNS{"s1._domainkey.bank.example": "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der)}
	if r := Check(context.Background(), b.Bytes(), "bank.example", dns.lookup); r.Sender != SenderConfirmed {
		t.Errorf("%+v", r)
	}
}

func TestLimitsAndTimeout(t *testing.T) {
	k := newKey(t)
	m := msg
	for i := 0; i < MaxSignatures+2; i++ {
		m = sign(t, m, "bank.example", k)
	}
	r := Check(context.Background(), []byte(m), "bank.example", fakeDNS{"s1._domainkey.bank.example": k.txt}.lookup)
	if len(r.DKIM) != MaxSignatures || !r.More || r.Sender != SenderConfirmed {
		t.Errorf("Signaturgrenze: %d %v %s", len(r.DKIM), r.More, r.Sender)
	}
	// Hängender DNS: Abbruch nach LookupTimeout je Abfrage
	start := time.Now()
	r = Check(context.Background(), []byte(sign(t, msg, "bank.example", k)), "bank.example", fakeDNS{"s1._domainkey.bank.example": "SLOW", "_dmarc.bank.example": "SLOW", "_dmarc.bank.example.": "SLOW"}.lookup)
	if d := time.Since(start); d > TotalTimeout+time.Second {
		t.Errorf("Zeitgrenze: %v", d)
	}
	if r.Sender != SenderUnknown {
		t.Errorf("hängender DNS: %+v", r)
	}
	// Keine Mail, kein From
	if r := Check(context.Background(), []byte("kaputt"), "", fakeDNS{}.lookup); r.Sender != SenderUnknown {
		t.Errorf("kein From: %+v", r)
	}
}

func TestLFLineEndings(t *testing.T) {
	// Gespeicherte .eml-Dateien haben oft nur LF statt CRLF.
	k := newKey(t)
	s := strings.ReplaceAll(sign(t, msg, "bank.example", k), "\r\n", "\n")
	if r := Check(context.Background(), []byte(s), "bank.example", fakeDNS{"s1._domainkey.bank.example": k.txt}.lookup); r.Sender != SenderConfirmed {
		t.Errorf("%+v", r)
	}
}

// Viele Versender (z. B. Mailgun, customer.io) befristen Signaturen per x= auf
// wenige Stunden. Eine sonst gültige Signatur bestätigt den Absender auch nach
// Ablauf; der Ablauf wird nur angezeigt. Eine veränderte Mail bleibt ungültig.
func TestExpiredSignature(t *testing.T) {
	k := newKey(t)
	msg := "From: Bank <info@bank.example>\r\nTo: a@b.example\r\nSubject: Rechnung\r\n\r\nbitte zahlen\r\n"
	var b bytes.Buffer
	expires := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	if err := dkim.Sign(&b, strings.NewReader(msg), &dkim.SignOptions{Domain: "mail.bank.example", Selector: "s1", Signer: k.priv, Expiration: expires}); err != nil {
		t.Fatal(err)
	}
	dns := fakeDNS{"s1._domainkey.mail.bank.example": k.txt, "_dmarc.bank.example": "v=DMARC1; p=reject"}
	r := Check(context.Background(), b.Bytes(), "bank.example", dns.lookup)
	if r.Sender != SenderConfirmed || len(r.DKIM) != 1 || r.DKIM[0].Result != "pass" || r.DKIM[0].Expired != expires.UTC().Format(time.RFC3339) {
		t.Fatalf("abgelaufen, sonst gültig: %+v", r)
	}
	tampered := strings.Replace(b.String(), "Subject: Rechnung", "Subject: Mahnung", 1)
	if r := Check(context.Background(), []byte(tampered), "bank.example", dns.lookup); r.Sender != SenderNotConfirmed || r.DKIM[0].Expired != "" {
		t.Fatalf("abgelaufen und verändert: %+v", r)
	}
	b.Reset()
	if err := dkim.Sign(&b, strings.NewReader(msg), &dkim.SignOptions{Domain: "mail.bank.example", Selector: "s1", Signer: k.priv, Expiration: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if r := Check(context.Background(), b.Bytes(), "bank.example", dns.lookup); r.Sender != SenderConfirmed || r.DKIM[0].Expired != "" {
		t.Fatalf("nicht abgelaufen: %+v", r)
	}
}
