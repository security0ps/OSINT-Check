package mail

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"path"
	"strings"
	"unicode/utf16"

	"osint-check/internal/ioc"
)

// Dieses Dateistück schaut in Anhänge hinein, ohne sie auszuführen, zu
// speichern oder ganz zu entpacken. Gelesen werden nur: die ersten Bytes, das
// Inhaltsverzeichnis eines ZIPs, wenige kleine XML-Dateien in Office-Dokumenten
// und die Verzeichniseinträge alter Office-Dateien. Die Grenzen gelten für die
// ganze Mail, damit viele Anhänge sie nicht umgehen.
const (
	maxZipEntries = 20000   // Einträge aller ZIPs zusammen
	maxXMLTotal   = 8 << 20 // entpackte XML-Bytes zusammen
	maxXMLFile    = 1 << 20 // entpackte Bytes je XML-Datei
	maxNamesShown = 3
)

const (
	reasonProgram   = "Der Inhalt ist ein Programm, der Dateiname zeigt das nicht"
	reasonType      = "Der Inhalt passt nicht zur Dateiendung"
	reasonMacro     = "Enthält Makros"
	reasonTemplate  = "Lädt beim Öffnen Inhalte aus dem Internet nach"
	reasonEncrypted = "Mit Passwort geschützt, Virenscanner können den Inhalt nicht prüfen"
	reasonUnclear   = "Beschädigt oder ungewöhnlich aufgebaut, der Inhalt ließ sich nicht vollständig prüfen"
	reasonZipRisky  = "Enthält riskante Dateien: "
	reasonZipRLO    = "Ein Dateiname im ZIP enthält ein Richtungszeichen, die angezeigte Endung ist gefälscht"
)

// inspect liefert die Auffälligkeiten im Inhalt eines Anhangs.
func (p *parser) inspect(name string, data []byte) []string {
	ext := ""
	if e := extensions(name); len(e) > 0 {
		ext = e[len(e)-1]
	}
	kind := fileKind(data)
	var out []string
	switch {
	case kind == "program" && !riskyExt[ext]:
		out = append(out, reasonProgram)
	case wrongType(ext, kind, data):
		out = append(out, reasonType)
	}
	switch kind {
	case "zip":
		out = append(out, p.inspectZip(name, ext, data)...)
	case "ole":
		macro, encrypted := inspectOLE(data)
		if macro {
			out = append(out, reasonMacro)
		}
		if encrypted {
			out = append(out, reasonEncrypted)
		}
	default:
		// Word öffnet manche absichtlich beschädigten Dokumente trotzdem.
		if ooxmlExt[ext] && kind == "" {
			out = append(out, reasonUnclear)
		}
	}
	return out
}

// ooxmlExt sind Office-Dateien, die innen ein ZIP sind.
var ooxmlExt = map[string]bool{
	"docx": true, "docm": true, "dotx": true, "dotm": true,
	"xlsx": true, "xlsm": true, "xltx": true, "xltm": true, "xlsb": true, "xlam": true,
	"pptx": true, "pptm": true, "potx": true, "potm": true, "ppsx": true, "ppsm": true,
}

var oleMagic = []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}

// fileKind erkennt die Dateiart an den ersten Bytes. "" heißt unbekannt.
func fileKind(b []byte) string {
	switch {
	case isPE(b), bytes.HasPrefix(b, []byte("\x7fELF")),
		bytes.HasPrefix(b, []byte{0x4C, 0, 0, 0, 1, 0x14, 2, 0}): // Windows-Verknüpfung (.lnk)
		return "program"
	case bytes.HasPrefix(b, []byte("PK\x03\x04")), bytes.HasPrefix(b, []byte("PK\x05\x06")):
		return "zip"
	case bytes.HasPrefix(b, oleMagic):
		return "ole"
	case bytes.HasPrefix(b, []byte("{\\rt")):
		return "rtf"
	case bytes.HasPrefix(b, []byte("%PDF")):
		return "pdf"
	}
	start := bytes.ToLower(bytes.TrimLeft(bytes.TrimPrefix(b[:min(len(b), 512)], []byte("\xef\xbb\xbf")), " \t\r\n"))
	if bytes.HasPrefix(start, []byte("<!doctype html")) || bytes.HasPrefix(start, []byte("<html")) {
		return "html"
	}
	return ""
}

// isPE prüft auf ein Windows-Programm. "MZ" allein genügt nicht, so kann auch
// ein Text beginnen.
func isPE(b []byte) bool {
	if len(b) < 64 || b[0] != 'M' || b[1] != 'Z' {
		return false
	}
	off := uint64(b[60]) | uint64(b[61])<<8 | uint64(b[62])<<16 | uint64(b[63])<<24
	return off+4 <= uint64(len(b)) && string(b[off:off+4]) == "PE\x00\x00"
}

// wrongType meldet einen erkannten Inhalt, der nicht zur Endung passt. Nur
// eindeutige Fälle: Ein .xls mit HTML oder ein .doc mit RTF kommt aus
// Exportfunktionen und ist normal, eine unbekannte Dateiart sagt nichts aus.
func wrongType(ext, kind string, data []byte) bool {
	if kind == "" || kind == "program" {
		return false
	}
	switch ext {
	case "pdf":
		return kind != "pdf"
	case "jpg", "jpeg", "png", "gif", "txt", "csv", "mp3", "mp4", "wav":
		return true
	}
	if ooxmlExt[ext] && kind != "zip" {
		// Mit Passwort geschützte Office-Dokumente stecken in einer OLE-Datei.
		_, encrypted := inspectOLE(data)
		return kind != "ole" || !encrypted
	}
	return false
}

// inspectZip liest das Inhaltsverzeichnis eines ZIPs.
func (p *parser) inspectZip(name, ext string, data []byte) []string {
	// Jeder Eintrag im Verzeichnis braucht diese Kennung. Die Zählung begrenzt
	// den Speicher, bevor archive/zip das Verzeichnis einliest.
	n := bytes.Count(data, []byte("PK\x01\x02"))
	if n > p.zipLeft {
		return []string{reasonUnclear}
	}
	p.zipLeft -= n
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) || r == nil {
		return []string{reasonUnclear}
	}

	var out, risky []string
	office, macro, encrypted, rlo, unclear, remote := false, false, false, false, false, false
	for _, f := range r.File {
		if strings.EqualFold(f.Name, "[Content_Types].xml") {
			office = true
		}
	}
	for _, f := range r.File {
		encrypted = encrypted || f.Flags&1 != 0
		full := strings.ReplaceAll(f.Name, `\`, "/")
		lower := strings.ToLower(full)
		// Die Namen zählen immer: Ein beliebiges ZIP sieht mit einer Datei
		// [Content_Types].xml wie ein Office-Dokument aus.
		if !strings.HasSuffix(lower, "/") {
			rlo = rlo || strings.ContainsAny(f.Name, "\u202e\u202d")
			if e := extensions(lower); len(e) > 0 && riskyExt[e[len(e)-1]] && !(office && officePart(ext, lower, e[len(e)-1])) {
				risky = append(risky, shortName(cleanName(strings.ToValidUTF8(path.Base(full), "�"))))
			}
		}
		if !office {
			continue
		}
		switch {
		case path.Base(lower) == "vbaproject.bin", strings.HasPrefix(strings.TrimPrefix(lower, "/"), "xl/macrosheets/"):
			macro = true
		case lower == "[content_types].xml":
			// Der Makro-Teil kann umbenannt sein, sein Typ steht dann hier.
			b, ok := p.readZipXML(f)
			unclear = unclear || !ok
			macro = macro || bytes.Contains(bytes.ToLower(b), []byte("vbaproject"))
		case strings.HasSuffix(lower, ".rels"):
			b, ok := p.readZipXML(f)
			targets, valid := remoteParts(b)
			unclear = unclear || !ok || !valid
			for _, t := range targets {
				in, known := ioc.Classify(t, p.opt)
				if known && in.Internal {
					continue // Vorlage im eigenen Netz
				}
				remote = true
				p.addLink(t, "", "Anhang "+shortName(name))
			}
		}
	}
	if macro {
		out = append(out, reasonMacro)
	}
	if remote {
		out = append(out, reasonTemplate)
	}
	if encrypted {
		out = append(out, reasonEncrypted)
	}
	if rlo {
		out = append(out, reasonZipRLO)
	}
	if len(risky) > 0 {
		more := ""
		if len(risky) > maxNamesShown {
			risky, more = risky[:maxNamesShown], ", …"
		}
		out = append(out, reasonZipRisky+strings.Join(risky, ", ")+more)
	}
	if unclear || ooxmlExt[ext] && !office {
		out = append(out, reasonUnclear)
	}
	return out
}

// officePart erkennt Bilder (.svg) und eingefügten Text (.html), die Office
// selbst in seinen Ordnern ablegt. Das gilt nur, wenn der Anhang auch als
// Office-Datei geöffnet wird, nicht bei einem .zip.
func officePart(ext, lower, partExt string) bool {
	switch ext {
	case "doc", "dot", "xls", "xlt", "ppt", "pot", "pps", "vsdx":
	default:
		if !ooxmlExt[ext] {
			return false
		}
	}
	if partExt != "svg" && partExt != "html" && partExt != "htm" {
		return false
	}
	dir, _, _ := strings.Cut(strings.TrimPrefix(lower, "/"), "/")
	return dir == "word" || dir == "xl" || dir == "ppt" || dir == "visio"
}

// readZipXML entpackt eine kleine XML-Datei. false heißt: nicht vollständig
// gelesen (zu groß, beschädigt oder Budget der Mail verbraucht).
func (p *parser) readZipXML(f *zip.File) ([]byte, bool) {
	limit := min(int64(maxXMLFile), p.xmlLeft)
	if limit <= 0 {
		return nil, false
	}
	rc, err := f.Open()
	if err != nil {
		return nil, false
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, limit+1))
	p.xmlLeft -= int64(len(b))
	return b, err == nil && int64(len(b)) <= limit
}

// remoteParts sucht in einer .rels-Datei Vorlagen und eingebettete Objekte, die
// Office beim Öffnen aus dem Internet lädt. Normale Links im Text zählen nicht.
func remoteParts(b []byte) (targets []string, valid bool) {
	d := xml.NewDecoder(bytes.NewReader(b))
	for {
		tok, err := d.Token()
		if err != nil {
			return targets, errors.Is(err, io.EOF)
		}
		el, ok := tok.(xml.StartElement)
		if !ok || el.Name.Local != "Relationship" {
			continue
		}
		var typ, target string
		external := false
		for _, a := range el.Attr {
			switch a.Name.Local {
			case "Type":
				typ = strings.ToLower(path.Base(a.Value))
			case "Target":
				target = strings.TrimSpace(a.Value)
			case "TargetMode":
				external = strings.EqualFold(strings.TrimSpace(a.Value), "External")
			}
		}
		if !external || typ != "attachedtemplate" && typ != "oleobject" && typ != "frame" {
			continue
		}
		// Vor der Adresse kann ein Zusatz wie "mhtml:" stehen.
		low := strings.ToLower(target)
		if i := strings.Index(low, "http"); i >= 0 && (strings.HasPrefix(low[i:], "http://") || strings.HasPrefix(low[i:], "https://")) {
			targets = append(targets, target[i:])
		}
	}
}

// inspectOLE durchsucht alte Office-Dateien (.doc, .xls, .ppt). Einträge ihres
// Verzeichnisses sind 128 Byte groß und liegen immer an einer durch 128
// teilbaren Stelle. Alle diese Stellen werden einmal angesehen, statt den
// Verweisen in der Datei zu folgen: So gibt es keine Schleifen, und der
// Aufwand ist linear.
func inspectOLE(b []byte) (macro, encrypted bool) {
	for i := 512; i+128 <= len(b); i += 128 {
		e := b[i : i+128]
		size := int(e[64]) | int(e[65])<<8 // Länge des Namens in Byte samt Null am Ende
		typ := e[66]                       // 1 = Ordner, 2 = Datei
		if size < 4 || size > 64 || size%2 != 0 || typ != 1 && typ != 2 {
			continue
		}
		u := make([]uint16, size/2-1)
		for j := range u {
			u[j] = uint16(e[2*j]) | uint16(e[2*j+1])<<8
		}
		switch strings.ToUpper(string(utf16.Decode(u))) {
		case "_VBA_PROJECT":
			macro = macro || typ == 2
		case "VBA":
			macro = macro || typ == 1
		case "ENCRYPTEDPACKAGE":
			encrypted = encrypted || typ == 2
		}
	}
	return macro, encrypted
}
