// Package mailauth prüft DKIM-Signaturen einer Mail selbst und bestimmt, ob
// der sichtbare Absender (From) dadurch bestätigt ist, nach den Regeln von
// DMARC (RFC 7489) für DKIM. Anders als Authentication-Results hängt das
// Ergebnis nicht von einem Header ab, den auch ein Absender schreiben könnte.
//
// SPF wird nicht selbst geprüft: Dafür bräuchte es die IP, die der eigene
// Mailserver gesehen hat, und den SPF-Eintrag zum Zeitpunkt des Empfangs.
//
// Für die Prüfung sind DNS-Abfragen nötig (DKIM-Schlüssel und DMARC-Eintrag
// der Absenderdomain). Sie lassen sich in config.json abschalten.
package mailauth

import (
	"bytes"
	"context"
	"errors"
	"mime"
	"net"
	"net/mail"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"osint-check/internal/thirdparty/msgauth/dkim"
	"osint-check/internal/thirdparty/msgauth/dmarc"
)

// Grenzen gegen langsame oder präparierte Mails.
const (
	MaxSignatures = 5
	LookupTimeout = 4 * time.Second
	TotalTimeout  = 10 * time.Second
)

// Ergebnis für den sichtbaren Absender.
const (
	SenderConfirmed    = "confirmed"     // gültige DKIM-Signatur, passend zur From-Domain
	SenderNotConfirmed = "not_confirmed" // keine gültige, passende DKIM-Signatur
	SenderUnknown      = "unknown"       // keine Aussage möglich (z. B. DNS nicht erreichbar, kein From)
)

// Signature ist das Ergebnis für eine DKIM-Signatur.
type Signature struct {
	Domain  string `json:"domain"`
	Result  string `json:"result"` // pass, fail, temperror, permerror
	Detail  string `json:"detail,omitempty"`
	Aligned bool   `json:"aligned"` // Domain passt zur From-Domain (laut DMARC-Regel)
	// BodyChanged: Kopfzeilen gültig signiert, nur der Text passt nicht mehr
	// (typisch für aus Outlook/Exchange gespeicherte oder umgeschriebene Mails).
	BodyChanged bool `json:"body_changed,omitempty"`
	// Expired nennt den Ablauf (x=) einer sonst gültigen Signatur. Er sagt
	// nichts über die Echtheit: x= begrenzt nur, wie lange Prüfer sie
	// akzeptieren sollen (RFC 6376, 3.5: "MAY be considered invalid").
	Expired string `json:"expired,omitempty"`
}

// Result ist das Ergebnis der eigenen Prüfung.
type Result struct {
	FromDomain   string      `json:"from_domain"`
	Sender       string      `json:"sender"`
	DKIM         []Signature `json:"dkim"`
	More         bool        `json:"more_signatures,omitempty"` // mehr als MaxSignatures, Rest nicht geprüft
	Policy       string      `json:"policy,omitempty"`          // DMARC-Richtlinie: none, quarantine, reject
	PolicyDomain string      `json:"policy_domain,omitempty"`   // Domain, deren DMARC-Eintrag gilt
	Alignment    string      `json:"alignment,omitempty"`       // relaxed oder strict
	PolicyError  string      `json:"policy_error,omitempty"`
	Error        string      `json:"error,omitempty"`
	// MultipleFrom: mehr als eine From-Kopfzeile oder mehrere Adressen darin.
	// Dann ist unklar, welcher Absender signiert ist; nie "bestätigt".
	MultipleFrom bool `json:"multiple_from,omitempty"`
	// HeaderError: Der Kopf ist nicht vollständig und eindeutig lesbar.
	// Dann ist ebenfalls unklar, welcher Absender signiert ist; nie "bestätigt".
	HeaderError string `json:"header_error,omitempty"`
	// BodyChanged: Der Absender ist nicht prüfbar, weil der Text nach der
	// Signatur verändert wurde; die Kopfzeilen sind gültig signiert.
	BodyChanged bool `json:"body_changed,omitempty"`
	// Exchange: Die Datei stammt aus Exchange/Outlook (X-MS-Exchange-Header).
	// Outlook speichert Mails nicht im Original, der Text passt dann fast nie.
	Exchange bool `json:"exchange,omitempty"`
}

// Lookup fragt TXT-Einträge ab. In Tests wird sie ersetzt, im Betrieb ist es
// der System-Resolver.
type Lookup func(ctx context.Context, name string) ([]string, error)

// SystemLookup nutzt den Resolver des Systems.
func SystemLookup(ctx context.Context, name string) ([]string, error) {
	return net.DefaultResolver.LookupTXT(ctx, name)
}

// Check prüft die DKIM-Signaturen von data und bewertet sie für fromDomain.
func Check(ctx context.Context, data []byte, fromDomain string, lookup Lookup) *Result {
	ctx, cancel := context.WithTimeout(ctx, TotalTimeout)
	defer cancel()
	from := strings.ToLower(strings.TrimSuffix(fromDomain, "."))
	r := &Result{FromDomain: from, Sender: SenderUnknown, DKIM: []Signature{}}
	txt := func(name string) ([]string, error) {
		c, cancel := context.WithTimeout(ctx, LookupTimeout)
		defer cancel()
		return lookup(c, name)
	}

	// DMARC-Eintrag zuerst: Er legt fest, ob die Domain exakt (strict) oder
	// nur in der Organisationsdomain (relaxed, Standard) passen muss. Ist der
	// Eintrag nicht abrufbar, gilt vorsichtshalber strict (unknownPolicy).
	strict, unknownPolicy := false, false
	if from != "" {
		rec, domain, err := policy(from, txt)
		switch {
		case err == nil:
			r.Policy, r.PolicyDomain = string(rec.Policy), domain
			if domain != from && rec.SubdomainPolicy != "" {
				r.Policy = string(rec.SubdomainPolicy)
			}
			strict = rec.DKIMAlignment == dmarc.AlignmentStrict
		case errors.Is(err, dmarc.ErrNoPolicy):
			r.PolicyError = "Kein DMARC-Eintrag"
		default:
			r.PolicyError = "DMARC-Eintrag nicht abrufbar"
			unknownPolicy = true
		}
	}
	r.Alignment = "relaxed"
	if strict {
		r.Alignment = "strict"
	}

	verifs, err := dkim.VerifyWithOptions(bytes.NewReader(data), &dkim.VerifyOptions{
		LookupTXT:        txt,
		MaxVerifications: MaxSignatures,
		IgnoreExpiration: true,
	})
	if errors.Is(err, dkim.ErrTooManySignatures) {
		r.More, err = true, nil
	}
	if err != nil {
		r.Error = "Signaturen nicht lesbar"
		return r
	}
	temp, relaxedOnly := false, false
	for _, v := range verifs {
		s := Signature{Domain: strings.ToLower(v.Domain), Result: "pass"}
		switch {
		case v.Err == nil:
			if !v.Expiration.IsZero() && time.Now().After(v.Expiration) {
				s.Expired = v.Expiration.UTC().Format(time.RFC3339)
			}
		case dkim.IsTempFail(v.Err):
			s.Result, s.Detail, temp = "temperror", "Schlüssel nicht abrufbar (DNS)", true
		case dkim.IsPermFail(v.Err):
			s.Result, s.Detail = "permerror", short(v.Err)
		case dkim.IsBodyChanged(v.Err):
			s.Result, s.Detail, s.BodyChanged = "fail", "Text nach der Signatur verändert, Kopfzeilen gültig signiert", true
		default:
			s.Result, s.Detail = "fail", short(v.Err)
		}
		s.Aligned = from != "" && aligned(s.Domain, from, strict || unknownPolicy)
		if unknownPolicy && s.Result == "pass" && !s.Aligned && from != "" && aligned(s.Domain, from, false) {
			relaxedOnly = true // passt nur relaxed; ob das reicht, sagt der DMARC-Eintrag
		}
		r.DKIM = append(r.DKIM, s)
	}
	r.MultipleFrom, r.HeaderError, r.Exchange = checkFrom(data)
	bodyChanged := false
	for _, s := range r.DKIM {
		if s.BodyChanged && s.Aligned {
			bodyChanged = true
		}
	}

	switch {
	case from == "":
	case r.MultipleFrom, r.HeaderError != "":
		r.Sender = SenderNotConfirmed
	case confirmed(r.DKIM):
		r.Sender = SenderConfirmed
	case bodyChanged:
		// Nur der Text weicht ab, die Kopfzeilen samt From sind gültig
		// signiert: keine Bestätigung (der Text kann ausgetauscht sein), aber
		// auch kein Fälschungsverdacht.
		r.BodyChanged = true
	case temp, relaxedOnly:
		// Ein Schlüssel oder der DMARC-Eintrag war nicht abrufbar; die
		// Signatur könnte gültig bzw. passend sein.
	default:
		r.Sender = SenderNotConfirmed
	}
	return r
}

// checkFrom zählt die From-Felder mit dem Header-Leser der DKIM-Prüfung, also
// genau so, wie die Signaturprüfung den Kopf sieht. RFC 5322 erlaubt genau
// ein From-Feld mit einer Adresse; die Signatur bezieht sich auf das unterste,
// angezeigt wird meist das oberste. Ist der Kopf nicht vollständig und
// eindeutig lesbar, wird das gemeldet und der Absender nie bestätigt.
func checkFrom(data []byte) (multiple bool, headerErr string, exchange bool) {
	fields, ok, err := dkim.HeaderFields(bytes.NewReader(data))
	if err != nil || !ok {
		return false, "Kopfzeilen nicht eindeutig lesbar", false
	}
	var froms []string
	for _, f := range fields {
		if f[0] == "from" {
			froms = append(froms, f[1])
		}
		if strings.HasPrefix(f[0], "x-ms-exchange-") {
			exchange = true
		}
	}
	if len(froms) > 1 {
		return true, "", exchange
	}
	// Mehrere Adressen in einem From-Feld. Umgebrochene Zeilen erst
	// zusammenfügen (RFC 5322, 2.2.3); ist das Feld nicht lesbar, ist auch
	// unklar, wer der Absender ist.
	if len(froms) == 1 {
		v := strings.NewReplacer("\r\n", "", "\n", "").Replace(froms[0])
		list, err := (&mail.AddressParser{WordDecoder: &mime.WordDecoder{}}).ParseList(v)
		if err != nil {
			return false, "Absender-Kopfzeile nicht lesbar", exchange
		}
		if len(list) > 1 {
			return true, "", exchange
		}
	}
	return false, "", exchange
}

func confirmed(sigs []Signature) bool {
	for _, s := range sigs {
		if s.Result == "pass" && s.Aligned {
			return true
		}
	}
	return false
}

// policy sucht den DMARC-Eintrag der From-Domain, sonst den der
// Organisationsdomain (RFC 7489, Abschnitt 6.6.3).
func policy(from string, txt func(string) ([]string, error)) (*dmarc.Record, string, error) {
	opt := &dmarc.LookupOptions{LookupTXT: txt}
	rec, err := dmarc.LookupWithOptions(from, opt)
	if !errors.Is(err, dmarc.ErrNoPolicy) {
		return rec, from, err
	}
	org := orgDomain(from)
	if org == from {
		return nil, from, err
	}
	rec, err = dmarc.LookupWithOptions(org, opt)
	return rec, org, err
}

// aligned prüft nach DMARC, ob die Signaturdomain zur From-Domain passt.
func aligned(d, from string, strict bool) bool {
	if d == from {
		return true
	}
	return !strict && orgDomain(d) == orgDomain(from)
}

func orgDomain(d string) string {
	if org, err := publicsuffix.EffectiveTLDPlusOne(d); err == nil {
		return org
	}
	return d
}

// short kürzt Fehlermeldungen der Bibliothek für die Anzeige.
func short(err error) string {
	s := strings.TrimPrefix(err.Error(), "dkim: ")
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}
