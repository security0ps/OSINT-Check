// Package mail zerlegt eine E-Mail im .eml-Format in Kopfzeilen, Links und
// Anhänge. Nichts aus der Mail wird ausgeführt, dargestellt oder geladen: Das
// Paket liest nur Bytes, berechnet Hashes und sammelt Prüfwerte. Alles läuft
// im Arbeitsspeicher und ist durch feste Grenzen abgesichert.
package mail

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	stdmail "net/mail"
	"net/netip"
	"net/textproto"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/publicsuffix"

	"osint-check/internal/ioc"
)

// Limits begrenzt, wie viel einer Mail gelesen wird.
type Limits struct {
	MaxSize    int64 // Größe der .eml-Datei
	MaxParts   int   // MIME-Teile insgesamt
	MaxDepth   int   // Verschachtelung von multipart-Teilen
	MaxNested  int   // weitergeleitete Mails in Mails
	MaxDecoded int64 // dekodierte Bytes insgesamt (Base64 usw.)
	MaxLinks   int   // verschiedene Links
	MaxText    int64 // Text oder HTML, das nach Links durchsucht wird, je Teil
}

// DefaultLimits sind die Grenzen im Betrieb.
var DefaultLimits = Limits{
	MaxSize:    25 << 20,
	MaxParts:   300,
	MaxDepth:   10,
	MaxNested:  3,
	MaxDecoded: 50 << 20,
	MaxLinks:   500,
	MaxText:    5 << 20,
}

var (
	// ErrTooLarge meldet eine Mail über MaxSize.
	ErrTooLarge = errors.New("Mail ist größer als 25 MB")
	// ErrNotMail meldet eine Datei, die keine lesbare Mail ist.
	ErrNotMail = errors.New("Datei ist keine lesbare E-Mail im .eml-Format")
)

// Auth sind die Ergebnisse der Absenderprüfung, wie sie im obersten
// Authentication-Results- oder Received-SPF-Header stehen. OSINT-Check prüft
// SPF, DKIM und DMARC nicht selbst und kennt die Empfangskette nicht: Die Werte
// sind unbestätigte Angaben aus der Mail (Verified ist immer false). Nur wenn
// der oberste Header vom eigenen Mailserver stammt, sind sie belastbar.
type Auth struct {
	Found bool   `json:"found"`
	SPF   string `json:"spf"`
	DKIM  string `json:"dkim"`
	DMARC string `json:"dmarc"`
	// CompAuth ist Microsofts zusammengesetzte Bewertung (Exchange Online),
	// auch für Domains ohne DMARC: pass, fail, softpass, none.
	CompAuth   string `json:"compauth,omitempty"`
	Source     string `json:"source,omitempty"`      // Authentication-Results oder Received-SPF
	AuthservID string `json:"authserv_id,omitempty"` // Server, der das Ergebnis eingetragen hat
	Header     string `json:"header,omitempty"`      // ausgewerteter Header, gekürzt
	Ignored    int    `json:"ignored,omitempty"`     // weitere, ältere Header, nicht ausgewertet
	Verified   bool   `json:"verified"`
}

// Warning ist ein Warnzeichen. Level ist "warn" oder "info".
type Warning struct {
	Code   string `json:"code"`
	Level  string `json:"level"`
	Text   string `json:"text"`
	Detail string `json:"detail,omitempty"`
}

// Link ist ein Ziel aus Text, HTML oder einem HTML-Anhang.
type Link struct {
	URL      string `json:"url"`
	Defanged string `json:"defanged"`
	Host     string `json:"host"`
	Text     string `json:"text,omitempty"`
	Origin   string `json:"origin"`
	Count    int    `json:"count"`
	Internal bool   `json:"internal,omitempty"`
	Share    bool   `json:"share,omitempty"`
	Personal bool   `json:"personal,omitempty"`
	Mismatch bool   `json:"mismatch,omitempty"`
	Trimmed  string `json:"trimmed,omitempty"` // im Fließtext hinter der URL abgeschnittene Zeichen
}

// Attachment ist ein Anhang. Er wird gehasht und auf Auffälligkeiten
// durchgesehen (inspect.go), nie ausgeführt oder gespeichert.
type Attachment struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Size    int64    `json:"size"`
	SHA256  string   `json:"sha256,omitempty"`
	Origin  string   `json:"origin"`
	Risky   bool     `json:"risky,omitempty"`
	Reasons []string `json:"reasons,omitempty"`
}

// Value ist ein Prüfwert für die normale Prüfung. Default sagt, ob er ohne
// Zutun geprüft wird. Vollständige URLs sind nie vorausgewählt.
type Value struct {
	Value    string `json:"value"`
	Type     string `json:"type"`
	Origin   string `json:"origin"`
	Default  bool   `json:"default"`
	Internal bool   `json:"internal,omitempty"`
}

// Report ist das Ergebnis der Analyse.
type Report struct {
	Subject        string       `json:"subject"`
	Date           string       `json:"date"`
	MessageID      string       `json:"message_id"`
	From           string       `json:"from"`
	FromName       string       `json:"from_name"`
	FromAddress    string       `json:"from_address"`
	FromDomain     string       `json:"from_domain"`
	ReplyTo        []string     `json:"reply_to"`
	ReturnPath     string       `json:"return_path"`
	Auth           Auth         `json:"auth"`
	SenderIP       string       `json:"sender_ip,omitempty"`
	SenderIPSource string       `json:"sender_ip_source,omitempty"`
	Warnings       []Warning    `json:"warnings"`
	Links          []Link       `json:"links"`
	Attachments    []Attachment `json:"attachments"`
	Values         []Value      `json:"values"`
	Notes          []string     `json:"notes"`
}

type parser struct {
	opt     ioc.Options
	lim     Limits
	rep     *Report
	parts   int
	decoded int64
	links   map[string]*Link
	notes   map[string]bool
	stopped bool
	// obfuscated zählt Links mit verfremdeter Domain (eine Warnung genügt)
	obfuscated int
	// zipLeft und xmlLeft begrenzen den Blick in Anhänge, siehe inspect.go
	zipLeft int
	xmlLeft int64
}

// Parse zerlegt eine Mail. opt bestimmt, welche Werte als intern gelten.
func Parse(data []byte, opt ioc.Options, lim Limits) (*Report, error) {
	if int64(len(data)) > lim.MaxSize {
		return nil, ErrTooLarge
	}
	p := &parser{opt: opt, lim: lim, links: map[string]*Link{}, notes: map[string]bool{},
		zipLeft: maxZipEntries, xmlLeft: maxXMLTotal,
		rep: &Report{ReplyTo: []string{}, Warnings: []Warning{}, Links: []Link{}, Attachments: []Attachment{}, Values: []Value{}, Notes: []string{}}}
	msg, err := stdmail.ReadMessage(bufio.NewReader(bytes.NewReader(data)))
	if err != nil || !looksLikeMail(msg.Header) {
		return nil, ErrNotMail
	}
	p.headers(msg.Header)
	p.walk(textproto.MIMEHeader(msg.Header), msg.Body, 0, 0, "Mail")
	p.finish()
	return p.rep, nil
}

func looksLikeMail(h stdmail.Header) bool {
	for _, k := range []string{"From", "Subject", "Date", "Received", "Message-Id", "Mime-Version"} {
		if h.Get(k) != "" {
			return true
		}
	}
	return false
}

func (p *parser) note(s string) {
	if !p.notes[s] {
		p.notes[s] = true
		p.rep.Notes = append(p.rep.Notes, s)
	}
}

// --- Kopfzeilen ---------------------------------------------------------

var (
	wordDecoder   = &mime.WordDecoder{CharsetReader: charsetReader}
	addressParser = &stdmail.AddressParser{WordDecoder: wordDecoder}
	reSenderIP    = regexp.MustCompile(`(?i)(?:client-ip=|sender ip is |smtp\.remote-ip=)\s*\[?([0-9a-f:.]+)`)
	reLooseFrom   = regexp.MustCompile(`^(.*)<\s*([^<>\s@]+@[^<>\s@]+)\s*>$`)
	reReceivedIP  = regexp.MustCompile(`\[(?:IPv6:)?([0-9A-Fa-f:.]+)\]`)
)

func decodeHeader(s string) string {
	if d, err := wordDecoder.DecodeHeader(s); err == nil {
		s = d
	}
	return clean(s, 500)
}

// clean entfernt Steuerzeichen und kürzt. Die Werte werden in der Oberfläche
// nur als Text angezeigt, das hier verhindert nur verwirrende Darstellungen.
func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return ' '
		}
		if unicode.IsControl(r) || r == '\u202e' || r == '\u202d' || r == '\u2066' || r == '\u2067' || r == '\u2068' || r == '\u2069' {
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) > max {
		s = string([]rune(s)[:max]) + "…"
	}
	return s
}

func (p *parser) headers(h stdmail.Header) {
	r := p.rep
	r.Subject = decodeHeader(h.Get("Subject"))
	r.Date = clean(h.Get("Date"), 100)
	r.MessageID = clean(h.Get("Message-Id"), 300)
	r.From = decodeHeader(h.Get("From"))
	// Genau eine From-Kopfzeile mit einer Adresse ist erlaubt. Bei mehreren
	// zeigt die Mail eine andere Adresse, als eine Signatur abdeckt.
	if froms := h["From"]; len(froms) > 1 {
		p.warn("multiple_from", "warn", "Mehrere Absender-Kopfzeilen (From); angezeigt wird die erste, eine Signatur kann sich auf eine andere beziehen", strconv.Itoa(len(froms)))
	} else if list, err := addressParser.ParseList(h.Get("From")); err == nil && len(list) > 1 {
		p.warn("multiple_from", "warn", "Mehrere Adressen in der Absender-Kopfzeile (From)", strconv.Itoa(len(list)))
	}
	if a, err := addressParser.Parse(h.Get("From")); err == nil {
		r.FromName = clean(a.Name, 200)
		r.FromAddress = clean(a.Address, 300)
		r.FromDomain = addrDomain(a.Address)
	} else if m := reLooseFrom.FindStringSubmatch(strings.TrimSpace(h.Get("From"))); m != nil && len(h["From"]) == 1 {
		// Viele Programme zeigen auch Absender an, die nicht der Norm
		// entsprechen, etwa: chef@firma.de <jemand@anderswo.example>
		if _, err := addressParser.ParseList(h.Get("From")); err != nil {
			r.FromName = strings.Trim(decodeHeader(m[1]), `"' `)
			r.FromAddress = clean(m[2], 300)
			r.FromDomain = addrDomain(m[2])
		}
	}
	p.displayName()
	if v := h.Get("Reply-To"); v != "" {
		if list, err := addressParser.ParseList(v); err == nil {
			for _, a := range list {
				r.ReplyTo = append(r.ReplyTo, clean(a.Address, 300))
			}
		} else {
			r.ReplyTo = append(r.ReplyTo, decodeHeader(v))
		}
	}
	r.ReturnPath = clean(strings.Trim(strings.TrimSpace(h.Get("Return-Path")), "<>"), 300)

	// Authentication-Results: Nur der oberste Eintrag zählt, er stammt im
	// Normalfall vom eigenen, empfangenden Server. Ältere Einträge kann der
	// Absender selbst geschrieben haben. Steht oben "none" oder nichts
	// Lesbares, wird bewusst nicht auf einen älteren Eintrag ausgewichen.
	if ars := h["Authentication-Results"]; len(ars) > 0 {
		v := ars[0]
		r.Auth.Found, r.Auth.Source, r.Auth.Ignored = true, "Authentication-Results", len(ars)-1
		r.Auth.Header = clean(v, 600)
		id, res := parseAuthResults(v)
		r.Auth.AuthservID = clean(id, 200)
		r.Auth.SPF, r.Auth.DKIM, r.Auth.DMARC, r.Auth.CompAuth = res["spf"], res["dkim"], res["dmarc"], res["compauth"]
		if ip := firstIP(reSenderIP, v); ip != "" {
			r.SenderIP, r.SenderIPSource = ip, "Authentication-Results"
		}
	} else if spf := h.Get("Received-Spf"); spf != "" {
		// Received-SPF nur, wenn es gar kein Authentication-Results gibt.
		r.Auth.Found, r.Auth.Source = true, "Received-SPF"
		r.Auth.Header = clean(spf, 600)
		if f := strings.Fields(stripComments(spf)); len(f) > 0 {
			r.Auth.SPF = authResult(strings.Trim(f[0], ";"))
		}
		if ip := firstIP(reSenderIP, spf); ip != "" {
			r.SenderIP, r.SenderIPSource = ip, "Received-SPF"
		}
	}
	// Ohne Angabe des eigenen Servers: die oberste öffentliche Adresse aus den
	// Received-Zeilen, also der Server, der die Mail zuletzt übergeben hat.
	if r.SenderIP == "" {
		for _, v := range h["Received"] {
			for _, m := range reReceivedIP.FindAllStringSubmatch(v, -1) {
				if ip := publicIP(m[1], p.opt); ip != "" {
					r.SenderIP, r.SenderIPSource = ip, "Received"
					break
				}
			}
			if r.SenderIP != "" {
				break
			}
		}
	}
	if r.SenderIP != "" && publicIP(r.SenderIP, p.opt) == "" {
		r.SenderIP, r.SenderIPSource = "", ""
	}
}

// displayName warnt, wenn der Anzeigename einen anderen Absender vortäuscht.
// Viele Mailprogramme zeigen nur diesen Namen und nicht die echte Adresse.
// Verglichen wird bewusst die registrierbare Domain und nicht die ganze
// Adresse: Newsletter und Teams senden oft mit einer anderen Adresse oder
// Subdomain derselben Organisation.
func (p *parser) displayName() {
	r := p.rep
	if r.FromDomain == "" {
		return
	}
	from, ok := ioc.Classify(r.FromDomain, p.opt)
	name := strings.NewReplacer("＠", "@", "﹫", "@").Replace(r.FromName)
	for _, tok := range strings.Fields(name) {
		tok = strings.Trim(tok, "<>()[]\"'.,;:|")
		in, known := ioc.Classify(tok, p.opt)
		if !known || in.Type != ioc.Domain || registrable(in.Value) == registrable(r.FromDomain) {
			continue
		}
		if strings.Contains(tok, "@") {
			p.warn("from_name_address", "warn", "Der Anzeigename enthält eine Adresse mit einer anderen Domain als der echte Absender", clean(tok, 200))
			return
		}
		// Fremde Domains im Namen sind normal ("Booking.com"), die eigene nicht.
		if in.Internal && !(ok && from.Internal) {
			p.warn("from_name_internal", "warn", "Der Anzeigename nennt eine eigene Domain, die Adresse ist aber fremd", clean(tok, 200))
			return
		}
	}
}

// authResults sind die Ergebnisse, die OSINT-Check als Wert übernimmt
// (RFC 8601 und 7489). Alles andere wird als "unbekannt" geführt.
var authResults = map[string]bool{
	"pass": true, "fail": true, "softfail": true, "neutral": true, "none": true,
	"temperror": true, "permerror": true, "policy": true,
	"softpass": true, // nur bei compauth (Microsoft)
}

func authResult(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	if !authResults[s] {
		return "unbekannt"
	}
	return s
}

// authParts zerlegt einen Authentication-Results-Header nach RFC 8601 in
// die durch ";" getrennten Abschnitte. Kommentare (auch verschachtelt) werden
// entfernt, Zeichen in Anführungszeichen trennen nichts und werden durch ""
// ersetzt, "\" maskiert das nächste Zeichen. Nur im ersten Abschnitt
// (authserv-id) bleibt ein zitierter Wert erhalten. Der Aufwand ist linear.
func authParts(v string) []string {
	var parts []string
	var b strings.Builder
	depth, quoted, esc := 0, false, false
	for _, c := range v {
		switch {
		case esc:
			esc = false
			if quoted && len(parts) == 0 && depth == 0 {
				b.WriteRune(c)
			}
		case c == '\\' && (quoted || depth > 0):
			esc = true
		case quoted:
			if c == '"' {
				quoted = false
				if len(parts) > 0 {
					b.WriteString(`""`)
				}
			} else if len(parts) == 0 {
				b.WriteRune(c)
			}
		case depth > 0:
			if c == '(' {
				depth++
			} else if c == ')' {
				depth--
			}
		case c == '(':
			depth++
			b.WriteByte(' ')
		case c == '"':
			quoted = true
		case c == ';':
			parts = append(parts, b.String())
			b.Reset()
		default:
			b.WriteRune(c)
		}
	}
	return append(parts, b.String())
}

// stripComments entfernt Kommentare in Klammern, auch verschachtelt, und
// beachtet Anführungszeichen und "\" (für Received-SPF).
func stripComments(s string) string {
	return strings.Join(authParts(s), ";")
}

var reAuthEq = regexp.MustCompile(`\s*=\s*`)

// parseAuthResults zerlegt einen Authentication-Results-Header in authserv-id
// und Ergebnisse. Gewertet wird nur "methode=ergebnis" am Anfang eines
// Abschnitts (Leerraum um "=" ist erlaubt), nicht Text in Eigenschaften,
// Kommentaren oder Anführungszeichen. Bei mehreren DKIM-Signaturen zählt ein
// "pass", sonst das erste Ergebnis.
func parseAuthResults(v string) (string, map[string]string) {
	parts := authParts(v)
	id := ""
	if f := strings.Fields(parts[0]); len(f) > 0 {
		id = f[0]
	}
	// Exchange Online lässt die authserv-id weg und beginnt direkt mit
	// "spf=pass ...". Dann ist der erste Abschnitt schon ein Ergebnis.
	results := parts[1:]
	if first := strings.Fields(reAuthEq.ReplaceAllString(parts[0], "=")); len(first) > 0 && strings.Contains(first[0], "=") {
		id, results = "", parts
	}
	res := map[string]string{}
	for _, part := range results {
		f := strings.Fields(reAuthEq.ReplaceAllString(part, "="))
		if len(f) == 0 {
			continue
		}
		method, result, ok := strings.Cut(f[0], "=")
		if !ok {
			continue
		}
		method = strings.ToLower(method)
		if i := strings.IndexByte(method, '/'); i >= 0 {
			method = method[:i]
		}
		if method != "spf" && method != "dkim" && method != "dmarc" && method != "compauth" {
			continue
		}
		result = authResult(result)
		if old, ok := res[method]; !ok || method == "dkim" && result == "pass" && old != "pass" {
			res[method] = result
		}
	}
	return id, res
}

func firstIP(re *regexp.Regexp, s string) string {
	m := re.FindStringSubmatch(s)
	if m == nil {
		return ""
	}
	// Satzzeichen hinter der Adresse abschneiden, aber ein gültiges "::" am
	// Ende einer IPv6-Adresse erhalten. Eine IP hat höchstens 45 Zeichen;
	// längere Kandidaten werden vorher gekürzt, sonst wird das Abschneiden
	// bei präparierten Headern quadratisch.
	v := m[1]
	if len(v) > 45 {
		v = v[:45]
	}
	for v != "" {
		if a, err := netip.ParseAddr(v); err == nil {
			return a.Unmap().String()
		}
		if !strings.ContainsAny(v[len(v)-1:], ".:") {
			break
		}
		v = v[:len(v)-1]
	}
	return ""
}

func publicIP(s string, opt ioc.Options) string {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	in, ok := ioc.Classify(a.Unmap().String(), opt)
	if !ok || in.Internal || !in.Type.IsIP() {
		return ""
	}
	return in.Value
}

func addrDomain(addr string) string {
	at := strings.LastIndex(addr, "@")
	if at < 0 {
		return ""
	}
	return strings.ToLower(strings.Trim(addr[at+1:], " >."))
}

// --- MIME ---------------------------------------------------------------

func (p *parser) walk(h textproto.MIMEHeader, body io.Reader, depth, nested int, origin string) {
	if p.stopped {
		return
	}
	p.parts++
	if p.parts > p.lim.MaxParts {
		p.note(fmt.Sprintf("Mehr als %d Teile, der Rest wurde nicht gelesen", p.lim.MaxParts))
		p.stopped = true
		return
	}
	ctype, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil || ctype == "" {
		ctype, params = "text/plain", map[string]string{}
	}
	disp, dparams, _ := mime.ParseMediaType(h.Get("Content-Disposition"))
	name := dparams["filename"]
	if name == "" {
		name = params["name"]
	}
	rlo := false
	if name != "" {
		raw := name
		if d, err := wordDecoder.DecodeHeader(raw); err == nil {
			raw = d
		}
		rlo = strings.ContainsAny(raw, "\u202e\u202d")
		// Voller Name für die Prüfung der Endung, gekürzt wird erst bei der Anzeige.
		name = cleanName(raw)
	}
	decoded := decodeTransfer(body, h.Get("Content-Transfer-Encoding"))

	switch {
	case strings.HasPrefix(ctype, "multipart/"):
		if depth >= p.lim.MaxDepth {
			p.note("Zu tief verschachtelte Mail, innere Teile wurden nicht gelesen")
			return
		}
		mr := multipart.NewReader(decoded, params["boundary"])
		for !p.stopped {
			part, err := mr.NextRawPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				p.note("Ein Teil der Mail ist beschädigt und wurde übersprungen")
				break
			}
			p.walk(part.Header, part, depth+1, nested, origin)
		}
	case ctype == "message/rfc822" || ctype == "message/global":
		data, ok := p.read(decoded, p.lim.MaxSize)
		if !ok {
			return
		}
		label := name
		if label == "" {
			label = "weitergeleitete Mail.eml"
		}
		p.attachment(label, ctype, data, origin, rlo)
		if nested >= p.lim.MaxNested {
			p.note("Zu viele weitergeleitete Mails ineinander, innere wurden nicht gelesen")
			return
		}
		inner, err := stdmail.ReadMessage(bufio.NewReader(bytes.NewReader(data)))
		if err != nil {
			p.note("Eine weitergeleitete Mail ist beschädigt")
			return
		}
		p.walk(textproto.MIMEHeader(inner.Header), inner.Body, depth+1, nested+1, "Weitergeleitete Mail")
	case disp != "attachment" && name == "" && (ctype == "text/plain" || ctype == "text/html"):
		data, ok := p.read(decoded, p.lim.MaxText)
		if !ok {
			return
		}
		text := toUTF8(data, params["charset"])
		where := origin
		if origin == "Mail" {
			where = "Mailtext"
		}
		if ctype == "text/html" {
			p.htmlLinks(text, where+" (HTML)")
		} else {
			p.textLinks(text, where)
		}
	default:
		data, ok := p.read(decoded, p.lim.MaxSize)
		if !ok {
			return
		}
		if name == "" {
			name = "(ohne Namen)"
		}
		p.attachment(name, ctype, data, origin, rlo)
		// HTML-Anhänge sind ein beliebter Weg für Phishing-Formulare.
		if lower := strings.ToLower(name); ctype == "text/html" || strings.HasSuffix(lower, ".html") || strings.HasSuffix(lower, ".htm") || strings.HasSuffix(lower, ".shtml") {
			if int64(len(data)) <= p.lim.MaxText {
				p.htmlLinks(toUTF8(data, params["charset"]), "Anhang "+shortName(name))
			}
		}
	}
}

// read liest höchstens max Bytes und achtet auf das Gesamtbudget für
// dekodierte Daten.
func (p *parser) read(r io.Reader, max int64) ([]byte, bool) {
	left := p.lim.MaxDecoded - p.decoded
	if left <= 0 {
		p.note("Dekodierte Daten über der Grenze, der Rest wurde nicht gelesen")
		p.stopped = true
		return nil, false
	}
	if max > left {
		max = left
	}
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	p.decoded += int64(len(data))
	if int64(len(data)) > max {
		p.note("Ein Teil war zu groß und wurde nicht vollständig gelesen")
		return nil, false
	}
	if err != nil {
		p.note("Ein Teil ließ sich nicht vollständig dekodieren")
		return nil, false
	}
	return data, true
}

func decodeTransfer(r io.Reader, cte string) io.Reader {
	switch strings.ToLower(strings.TrimSpace(cte)) {
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, &base64Filter{r: r})
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	}
	return r
}

// base64Filter lässt nur Base64-Zeichen durch. Mails brechen Base64 in Zeilen
// um, manche Programme fügen Leerzeichen ein.
type base64Filter struct{ r io.Reader }

func (f *base64Filter) Read(b []byte) (int, error) {
	for {
		n, err := f.r.Read(b)
		j := 0
		for _, c := range b[:n] {
			if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=' {
				b[j] = c
				j++
			}
		}
		if j > 0 || err != nil {
			return j, err
		}
	}
}

// --- Anhänge ------------------------------------------------------------

var (
	riskyExt = map[string]bool{
		"exe": true, "scr": true, "com": true, "pif": true, "bat": true, "cmd": true, "ps1": true,
		"vbs": true, "vbe": true, "js": true, "jse": true, "wsf": true, "wsh": true, "hta": true,
		"msi": true, "msp": true, "lnk": true, "iso": true, "img": true, "vhd": true, "vhdx": true,
		"jar": true, "html": true, "htm": true, "shtml": true, "svg": true, "one": true, "xll": true,
		"docm": true, "xlsm": true, "pptm": true, "dotm": true, "xlam": true, "cpl": true, "reg": true,
		"chm": true, "appx": true, "msix": true, "url": true, "library-ms": true, "dll": true,
	}
	decoyExt = map[string]bool{
		"pdf": true, "doc": true, "docx": true, "xls": true, "xlsx": true, "ppt": true, "pptx": true,
		"txt": true, "jpg": true, "jpeg": true, "png": true, "gif": true, "csv": true, "rtf": true,
		"zip": true, "mp3": true, "mp4": true, "wav": true,
	}
)

// maxNameCheck begrenzt den Dateinamen, an dem die Endung bestimmt wird.
// Angezeigt werden höchstens maxNameShow Zeichen, die Endung bleibt sichtbar.
const (
	maxNameCheck = 4096
	maxNameShow  = 255
)

// cleanName bereinigt einen Dateinamen und kürzt ihn bei Überlänge in der
// Mitte, so bleibt die Endung für die Prüfung erhalten.
func cleanName(raw string) string {
	r := []rune(clean(raw, math.MaxInt))
	if len(r) <= maxNameCheck {
		return string(r)
	}
	return string(r[:100]) + "…" + string(r[len(r)-(maxNameCheck-101):])
}

// shortName kürzt lange Namen in der Mitte, damit die Endung sichtbar bleibt.
func shortName(name string) string {
	r := []rune(name)
	if len(r) <= maxNameShow {
		return name
	}
	tail := 40
	return string(r[:maxNameShow-tail-1]) + "…" + string(r[len(r)-tail:])
}

func (p *parser) attachment(name, ctype string, data []byte, origin string, rlo bool) {
	sum := sha256.Sum256(data)
	a := Attachment{Name: shortName(name), Type: ctype, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:]), Origin: origin}
	exts := extensions(name)
	if len(exts) > 0 && riskyExt[exts[len(exts)-1]] {
		a.Risky = true
		a.Reasons = append(a.Reasons, "Dateityp ."+exts[len(exts)-1]+" kann Code ausführen")
	}
	if len(exts) >= 2 && decoyExt[exts[len(exts)-2]] && riskyExt[exts[len(exts)-1]] {
		a.Risky = true
		a.Reasons = append(a.Reasons, "Doppelte Endung täuscht einen harmlosen Dateityp vor")
	}
	if rlo {
		a.Risky = true
		a.Reasons = append(a.Reasons, "Dateiname enthält ein Richtungszeichen, die angezeigte Endung ist gefälscht")
	}
	if found := p.inspect(name, data); len(found) > 0 {
		a.Risky = true
		a.Reasons = append(a.Reasons, found...)
	}
	p.rep.Attachments = append(p.rep.Attachments, a)
}

func extensions(name string) []string {
	base := strings.ToLower(strings.TrimSpace(name))
	if i := strings.LastIndexAny(base, `/\`); i >= 0 {
		base = base[i+1:]
	}
	parts := strings.Split(base, ".")
	if len(parts) < 2 {
		return nil
	}
	out := []string{}
	for _, e := range parts[1:] {
		out = append(out, strings.TrimSpace(e))
	}
	return out
}

// --- Abschluss: Warnungen und Prüfwerte ----------------------------------

func registrable(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if _, err := netip.ParseAddr(host); err == nil {
		return host
	}
	if d, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return d
	}
	return host
}

func (p *parser) warn(code, level, text, detail string) {
	p.rep.Warnings = append(p.rep.Warnings, Warning{Code: code, Level: level, Text: text, Detail: detail})
}

func (p *parser) finish() {
	r := p.rep
	from := registrable(r.FromDomain)
	if from != "" {
		seen := map[string]bool{}
		for _, a := range r.ReplyTo {
			d := registrable(addrDomain(a))
			if d != "" && d != from && !seen[d] {
				seen[d] = true
				p.warn("reply_to_mismatch", "warn", "Antworten gehen an eine andere Domain als der Absender", d)
			}
		}
		if d := registrable(addrDomain(r.ReturnPath)); d != "" && d != from {
			p.warn("return_path_mismatch", "info", "Rückläufer gehen an eine andere Domain als der Absender (bei Newslettern üblich)", d)
		}
	}
	if !r.Auth.Found {
		p.warn("auth_missing", "info", "Keine Ergebnisse der Absenderprüfung (SPF, DKIM, DMARC) in der Mail", "")
	} else if r.Auth.Ignored > 0 {
		p.warn("auth_older", "info", "Weitere, ältere Authentication-Results-Header nicht ausgewertet (könnten vom Absender stammen)", strconv.Itoa(r.Auth.Ignored))
	}
	for _, x := range []struct{ name, res string }{{"SPF", r.Auth.SPF}, {"DKIM", r.Auth.DKIM}, {"DMARC", r.Auth.DMARC}, {"compauth", r.Auth.CompAuth}} {
		switch x.res {
		case "fail", "softfail", "permerror", "temperror":
			p.warn("auth_fail", "warn", x.name+" fehlgeschlagen", x.res)
		}
	}

	links := make([]*Link, 0, len(p.links))
	for _, l := range p.links {
		links = append(links, l)
	}
	sort.SliceStable(links, func(i, j int) bool {
		return links[i].Host < links[j].Host || links[i].Host == links[j].Host && links[i].URL < links[j].URL
	})
	mismatch, share, personal := 0, 0, 0
	for _, l := range links {
		r.Links = append(r.Links, *l)
		if l.Mismatch {
			mismatch++
		}
		if l.Share {
			share++
		}
		if l.Personal {
			personal++
		}
	}
	if mismatch > 0 {
		p.warn("link_mismatch", "warn", "Linktext zeigt eine andere Adresse als das tatsächliche Ziel", fmt.Sprint(mismatch))
	}
	if share > 0 {
		p.warn("share_link", "info", "Links zu Freigabediensten: Die URL ist der Zugang zur Datei", fmt.Sprint(share))
	}
	if personal > 0 {
		p.warn("personal_link", "info", "Links mit persönlichen Daten oder Tokens", fmt.Sprint(personal))
	}
	risky := 0
	for _, a := range r.Attachments {
		if a.Risky {
			risky++
		}
	}
	if risky > 0 {
		p.warn("risky_attachment", "warn", "Riskante Anhänge", fmt.Sprint(risky))
	}
	p.values()
}

// values stellt die Prüfwerte zusammen, wichtigste zuerst, damit bei mehr
// als 100 Werten die unwichtigsten wegfallen.
func (p *parser) values() {
	r := p.rep
	index := map[string]int{}
	// add nimmt nur Werte der erwarteten Art auf: Aus einer kaputten Adresse
	// wie "@0.AA/" darf keine vorausgewählte URL werden.
	add := func(raw, origin string, def bool, want func(ioc.Type) bool) {
		in, ok := ioc.Classify(raw, p.opt)
		if !ok || !want(in.Type) {
			return
		}
		k := string(in.Type) + "|" + in.Value
		if i, ok := index[k]; ok {
			v := &r.Values[i]
			if !strings.Contains(v.Origin, origin) {
				v.Origin += "; " + origin
			}
			v.Default = v.Default || def
			return
		}
		index[k] = len(r.Values)
		r.Values = append(r.Values, Value{Value: in.Value, Type: string(in.Type), Origin: origin, Default: def, Internal: in.Internal})
	}
	for _, a := range r.Attachments {
		if a.SHA256 != "" {
			add(a.SHA256, "Anhang "+a.Name, true, ioc.Type.IsHash)
		}
	}
	if r.SenderIP != "" {
		add(r.SenderIP, "Einliefernder Server", true, ioc.Type.IsIP)
	}
	if r.FromDomain != "" {
		add(r.FromDomain, "Absender", true, isDomain)
	}
	for _, a := range r.ReplyTo {
		if d := addrDomain(a); d != "" {
			add(d, "Antwortadresse", true, isDomain)
		}
	}
	if d := addrDomain(r.ReturnPath); d != "" {
		add(d, "Return-Path", true, isDomain)
	}
	// Domains der Links. Bei Freigabediensten sagt die Domain nichts aus und
	// kostet nur Kontingent, deshalb nicht vorausgewählt.
	for _, l := range r.Links {
		add(l.Host, "Link: "+l.Origin, !l.Share, isHost)
	}
	// Vollständige URLs nur auf ausdrücklichen Wunsch.
	for _, l := range r.Links {
		add(l.URL, "Link: "+l.Origin, false, isURL)
	}
}

func isDomain(t ioc.Type) bool { return t == ioc.Domain }
func isHost(t ioc.Type) bool   { return t == ioc.Domain || t.IsIP() }
func isURL(t ioc.Type) bool    { return t == ioc.URL }
