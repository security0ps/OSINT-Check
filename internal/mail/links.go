package mail

import (
	"bytes"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"

	"osint-check/internal/ioc"
)

var (
	reTextURL = regexp.MustCompile(`(?i)\b(?:https?://|www\.)[^\s<>"'\x60{}|\\^\[\]]+`)
	reEmailIn = regexp.MustCompile(`(?i)[a-z0-9._%+-]+(?:@|%40)[a-z0-9.-]+\.[a-z]{2,}`)

	// Datei- und Freigabedienste: Die Domain ist immer unauffällig, die URL
	// selbst ist der Zugang zur Datei.
	shareDomains = []string{
		"dropbox.com", "dropboxusercontent.com", "db.tt",
		"1drv.ms", "onedrive.live.com", "sharepoint.com", "sharepoint-df.com",
		"docs.google.com", "drive.google.com", "drive.usercontent.google.com", "sites.google.com",
		"storage.googleapis.com", "firebasestorage.googleapis.com",
		"wetransfer.com", "we.tl", "box.com", "mega.nz", "mediafire.com", "icloud.com",
		"files.fm", "sendspace.com", "filemail.com", "swisstransfer.com", "transfernow.net",
		"dl.dropboxusercontent.com", "my.sharepoint.com",
	}
)

// textLinks sucht URLs in Klartext.
func (p *parser) textLinks(text, origin string) {
	for _, m := range reTextURL.FindAllString(text, -1) {
		m, rest := trimURLEnd(m)
		if strings.HasPrefix(strings.ToLower(m), "www.") {
			m = "http://" + m
		}
		if l := p.addLink(m, "", origin); l != nil && rest != "" && l.Trimmed == "" {
			l.Trimmed = clean(rest, 20)
		}
	}
}

// trimURLEnd schneidet Satzzeichen hinter einer URL im Fließtext ab und gibt
// den abgeschnittenen Rest zurück, damit er angezeigt werden kann (ein Punkt
// am Ende kann auch zur URL gehören). Eine schließende Klammer bleibt, wenn
// sie zu einer öffnenden in der URL gehört, etwa bei
// https://de.wikipedia.org/wiki/Bank_(Begriffsklärung). Die Klammern werden
// einmal gezählt, der Aufwand ist linear zur Länge.
func trimURLEnd(m string) (string, string) {
	open, closed := strings.Count(m, "("), strings.Count(m, ")")
	end := len(m)
	for end > 0 {
		c := m[end-1]
		switch {
		case strings.IndexByte(".,;:!?>'\"", c) >= 0:
			end--
		case c == ')' && open < closed:
			closed--
			end--
		default:
			return m[:end], m[end:]
		}
	}
	return "", m
}

// htmlLinks liest Ziele aus HTML, ohne es darzustellen: Verweise, Formulare,
// eingebettete Rahmen und Bereiche von Bildkarten. Bilder werden nicht
// aufgenommen, das sind meist Tracking-Pixel und Logos.
func (p *parser) htmlLinks(text, origin string) {
	z := html.NewTokenizer(strings.NewReader(text))
	var href string
	var anchor strings.Builder
	inA := false
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			if inA {
				p.addLink(href, anchor.String(), origin)
			}
			return
		case html.StartTagToken, html.SelfClosingTagToken:
			tok := z.Token()
			attr := ""
			switch tok.Data {
			case "a", "area":
				attr = "href"
			case "form":
				attr = "action"
			case "iframe", "frame":
				attr = "src"
			case "meta":
				// <meta http-equiv="refresh" content="0;url=…">
				var refresh bool
				var content string
				for _, a := range tok.Attr {
					if strings.EqualFold(a.Key, "http-equiv") && strings.EqualFold(a.Val, "refresh") {
						refresh = true
					}
					if strings.EqualFold(a.Key, "content") {
						content = a.Val
					}
				}
				if i := strings.Index(strings.ToLower(content), "url="); refresh && i >= 0 {
					p.addLink(strings.Trim(content[i+4:], `'" `), "", origin)
				}
			}
			if attr == "" {
				continue
			}
			val := ""
			for _, a := range tok.Attr {
				if strings.EqualFold(a.Key, attr) {
					val = strings.TrimSpace(a.Val)
				}
			}
			if tok.Data == "a" && tt == html.StartTagToken {
				if inA {
					p.addLink(href, anchor.String(), origin)
				}
				inA, href = true, val
				anchor.Reset()
				continue
			}
			p.addLink(val, "", origin)
		case html.TextToken:
			if inA && anchor.Len() < 500 {
				anchor.Write(z.Text())
			}
		case html.EndTagToken:
			if name, _ := z.TagName(); inA && string(name) == "a" {
				p.addLink(href, anchor.String(), origin)
				inA = false
			}
		}
	}
}

// addLink nimmt ein Ziel auf. Nur http, https und ftp, keine mailto- oder
// Javascript-Adressen.
// addLink nimmt einen Link auf und gibt ihn zurück (nil, wenn er nicht
// aufgenommen wurde).
func (p *parser) addLink(raw, text, origin string) *Link {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	in, ok := ioc.Classify(raw, p.opt)
	// Unsichtbare oder verfremdete Zeichen in der Domain sind ein Warnzeichen,
	// auch wenn die Domain nach UTS 46 normal lesbar ist (einmal je Mail).
	if ioc.ObfuscatedHost(linkHost(raw)) {
		if p.obfuscated++; p.obfuscated == 1 {
			p.warn("obfuscated_link", "warn", "Link mit unsichtbaren oder verfremdeten Zeichen in der Domain", clean(raw, 200))
		}
	}
	if !ok || in.Type != ioc.URL {
		return nil
	}
	if l, ok := p.links[in.Value]; ok {
		l.Count++
		// Jedes Vorkommen einzeln prüfen: Ein täuschender Text zählt, egal ob
		// der Link vorher schon mit harmlosem Text vorkam. Angezeigt wird dann
		// der täuschende Text.
		if text != "" {
			if !l.Mismatch && mismatch(text, l.Host, p.opt) {
				l.Mismatch, l.Text = true, clean(text, 200)
			} else if l.Text == "" {
				l.Text = clean(text, 200)
			}
		}
		return l
	}
	if len(p.links) >= p.lim.MaxLinks {
		p.note(fmt.Sprintf("Mehr als %d verschiedene Links, der Rest wurde nicht aufgenommen", p.lim.MaxLinks))
		return nil
	}
	l := &Link{
		URL: in.Value, Defanged: in.Defanged, Host: in.Host, Text: clean(text, 200), Origin: origin, Count: 1,
		Internal: in.Internal, Share: isShare(in.Host), Personal: personal(in), Mismatch: mismatch(text, in.Host, p.opt),
	}
	p.links[in.Value] = l
	return l
}

func isShare(host string) bool {
	host = strings.ToLower(host)
	for _, d := range shareDomains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// personal erkennt Links mit Mailadressen oder typischen Token-Parametern.
func personal(in ioc.Indicator) bool {
	if len(in.Notes) > 0 {
		return true
	}
	if u, err := url.Parse(in.Value); err == nil {
		if reEmailIn.MatchString(u.RawQuery) || reEmailIn.MatchString(u.EscapedPath()) {
			return true
		}
	}
	return false
}

// mismatch meldet einen Linktext, der selbst wie eine Adresse aussieht, aber
// auf eine andere Domain zeigt als das Ziel.
func mismatch(text, host string, opt ioc.Options) bool {
	for _, tok := range strings.Fields(text) {
		tok = strings.Trim(tok, "<>()[]\"'.,;:")
		in, ok := ioc.Classify(tok, opt)
		if !ok {
			continue
		}
		shown := ""
		switch in.Type {
		case ioc.URL:
			shown = in.Host
		case ioc.Domain:
			shown = in.Value
		default:
			continue
		}
		return registrable(shown) != registrable(host)
	}
	return false
}

// --- Zeichensätze -------------------------------------------------------

// win1252 belegt 0x80–0x9F anders als ISO-8859-1 (€, typografische Zeichen).
var win1252 = [32]rune{
	'€', '�', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '�', 'Ž', '�',
	'�', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '�', 'ž', 'Ÿ',
}

// latin9 sind die Abweichungen von ISO-8859-15 gegenüber ISO-8859-1.
var latin9 = map[byte]rune{0xA4: '€', 0xA6: 'Š', 0xA8: 'š', 0xB4: 'Ž', 0xB8: 'ž', 0xBC: 'Œ', 0xBD: 'œ', 0xBE: 'Ÿ'}

// toUTF8 wandelt die in deutschsprachigen Mails üblichen Zeichensätze um.
// Unbekannte Zeichensätze bleiben, wie sie sind; Links sind ohnehin ASCII.
func toUTF8(b []byte, charset string) string {
	cs := strings.ToLower(strings.Trim(strings.TrimSpace(charset), `"'`))
	switch cs {
	case "iso-8859-1", "latin1", "iso8859-1", "l1", "us-ascii", "ascii":
		if cs == "us-ascii" || cs == "ascii" {
			if utf8.Valid(b) {
				return string(b)
			}
		}
		return single(b, nil, false)
	case "windows-1252", "cp1252", "x-cp1252":
		return single(b, nil, true)
	case "iso-8859-15", "latin9", "latin-9", "iso8859-15":
		return single(b, latin9, false)
	}
	if utf8.Valid(b) {
		return string(b)
	}
	return string(bytes.ToValidUTF8(b, []byte("�")))
}

func single(b []byte, extra map[byte]rune, cp1252 bool) string {
	var sb strings.Builder
	sb.Grow(len(b))
	for _, c := range b {
		switch {
		case extra != nil && extra[c] != 0:
			sb.WriteRune(extra[c])
		case cp1252 && c >= 0x80 && c <= 0x9F:
			sb.WriteRune(win1252[c-0x80])
		default:
			sb.WriteRune(rune(c))
		}
	}
	return sb.String()
}

// charsetReader dient dem Dekodieren von Kopfzeilen (=?charset?…?=).
func charsetReader(charset string, input io.Reader) (io.Reader, error) {
	b, err := io.ReadAll(io.LimitReader(input, 1<<16))
	if err != nil {
		return nil, err
	}
	return strings.NewReader(toUTF8(b, charset)), nil
}

// linkHost liest den Host eines Links grob aus, ohne ihn zu normalisieren.
func linkHost(raw string) string {
	if i := strings.Index(raw, "://"); i >= 0 {
		raw = raw[i+3:]
	}
	if i := strings.IndexAny(raw, "/?#"); i >= 0 {
		raw = raw[:i]
	}
	if i := strings.LastIndexByte(raw, '@'); i >= 0 {
		raw = raw[i+1:]
	}
	return raw
}
