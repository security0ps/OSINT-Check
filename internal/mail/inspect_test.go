package mail

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"slices"
	"testing"
	"time"
	"unicode/utf16"
)

// Alle Dateien hier sind nachgebaut und enthalten keinen ausführbaren Code.

type entry struct {
	name, body string
	flags      uint16
}

func makeZip(t testing.TB, entries ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, e := range entries {
		f, err := w.CreateHeader(&zip.FileHeader{Name: e.name, Method: zip.Deflate, Flags: e.flags})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func makeOLE(names map[string]byte) []byte {
	b := make([]byte, 512, 4096)
	copy(b, oleMagic)
	for name, typ := range names {
		e := make([]byte, 128)
		u := utf16.Encode([]rune(name))
		for i, c := range u {
			binary.LittleEndian.PutUint16(e[2*i:], c)
		}
		binary.LittleEndian.PutUint16(e[64:], uint16(2*len(u)+2))
		e[66] = typ
		b = append(b, e...)
	}
	return b
}

func makePE() []byte {
	b := make([]byte, 128)
	copy(b, "MZ")
	b[60] = 64
	copy(b[64:], "PE\x00\x00")
	return b
}

func rel(typ, target, mode string) entry {
	return entry{name: "word/_rels/settings.xml.rels", body: `<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/` + typ + `" Target="` + target + `" TargetMode="` + mode + `"/></Relationships>`}
}

func attach(t testing.TB, name string, data []byte) *Report {
	t.Helper()
	msg := "From: a@example.com\r\nSubject: x\r\nMIME-Version: 1.0\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"" + name + "\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(data)
	r, err := Parse([]byte(msg), testOpt, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Attachments) != 1 {
		t.Fatalf("Anhänge: %+v", r.Attachments)
	}
	return r
}

func TestInspectAttachments(t *testing.T) {
	types := entry{name: "[Content_Types].xml", body: "<Types/>"}
	doc := entry{name: "word/document.xml", body: "<w/>"}
	for _, c := range []struct {
		name string
		data []byte
		want []string
	}{
		// unauffällig
		{"brief.docx", makeZip(t, types, doc), nil},
		{"brief.docx", makeZip(t, types, doc, rel("hyperlink", "https://example.com/x", "External")), nil},
		{"brief.docx", makeZip(t, types, doc, rel("attachedTemplate", "file:///C:/Vorlagen/Normal.dotm", "External")), nil},
		{"brief.docx", makeZip(t, types, doc, rel("attachedTemplate", "https://vorlagen.firma.de/a.dotx", "External")), nil},
		{"alt.doc", makeOLE(map[string]byte{"WordDocument": 2, "Root Entry": 5}), nil},
		{"export.xls", []byte("<html><table></table></html>"), nil},
		{"brief.doc", []byte(`{\rtf1 Hallo}`), nil},
		{"fotos.zip", makeZip(t, entry{name: "a/b.jpg"}, entry{name: "programme.js/"}), nil},
		{"a.pdf", []byte("%PDF-1.7"), nil},
		{"notiz.txt", []byte("MZ ist ein Kürzel und kein Programm, dieser Text ist lang genug für die Prüfung der Kopfdaten."), nil},
		// auffällig
		{"brief.docx", makeZip(t, types, entry{name: "word/vbaProject.bin"}), []string{reasonMacro}},
		{"brief.doc", makeZip(t, types, entry{name: `word\VBAPROJECT.BIN`}), []string{reasonMacro}},
		{"brief.docx", makeZip(t, entry{name: "[Content_Types].xml", body: `<Override PartName="/word/x.bin" ContentType="application/vnd.ms-office.vbaProject"/>`}, entry{name: "word/x.bin"}), []string{reasonMacro}},
		{"tab.xlsx", makeZip(t, types, entry{name: "xl/macrosheets/sheet1.xml"}), []string{reasonMacro}},
		{"alt.doc", makeOLE(map[string]byte{"_VBA_PROJECT": 2}), []string{reasonMacro}},
		{"alt.xls", makeOLE(map[string]byte{"vba": 1}), []string{reasonMacro}},
		{"geheim.docx", makeOLE(map[string]byte{"EncryptedPackage": 2}), []string{reasonEncrypted}},
		{"brief.docx", makeOLE(map[string]byte{"WordDocument": 2}), []string{reasonType}},
		{"brief.docx", makeZip(t, types, doc, rel("attachedTemplate", "https://boese.example.com/a.dotm", "External")), []string{reasonTemplate}},
		{"brief.docx", makeZip(t, types, doc, rel("oleObject", "mhtml:http://boese.example.com/a.html!x", "External")), []string{reasonTemplate}},
		{"brief.docx", makeZip(t, types, entry{name: "word/_rels/a.rels", body: "<Relationships><kaputt"}), []string{reasonUnclear}},
		{"brief.docx", []byte("PK\x03\x04 kaputt"), []string{reasonUnclear}},
		{"rechnung.pdf", makePE(), []string{reasonProgram}},
		{"rechnung", makePE(), []string{reasonProgram}},
		{"rechnung.pdf", makeZip(t, doc), []string{reasonType}},
		{"rechnung.pdf", []byte("\xef\xbb\xbf <!DOCTYPE html><html>"), []string{reasonType}},
		{"a.zip", makeZip(t, entry{name: "x/Rechnung.pdf.exe"}), []string{reasonZipRisky + "Rechnung.pdf.exe"}},
		{"a.zip", makeZip(t, entry{name: "1.js"}, entry{name: "2.js"}, entry{name: "3.js"}, entry{name: "4.js"}), []string{reasonZipRisky + "1.js, 2.js, 3.js, …"}},
		{"a.zip", makeZip(t, entry{name: "brief.pdf", flags: 1}), []string{reasonEncrypted}},
		{"a.zip", makeZip(t, entry{name: "rechnung\u202efdp.txt"}), []string{reasonZipRLO}},
		// Office-Dokument und ZIP gemischt
		{"bilder.pptx", makeZip(t, types, entry{name: "ppt/media/image1.svg"}, entry{name: "word/afchunk.htm"}, entry{name: "word/embeddings/tabelle.xlsx"}), nil},
		{"alt.doc", makeZip(t, types, doc, entry{name: "word/media/image1.svg"}), nil},
		{"a.zip", makeZip(t, types, doc), nil},
		{"a.zip", makeZip(t, types, entry{name: "Rechnung.pdf.exe"}), []string{reasonZipRisky + "Rechnung.pdf.exe"}},
		{"a.zip", makeZip(t, types, entry{name: "word/seite.html"}), []string{reasonZipRisky + "seite.html"}},
		{"a.zip", makeZip(t, types, entry{name: "rechnung\u202efdp.txt"}), []string{reasonZipRLO}},
		{"brief.docx", makeZip(t, types, doc, entry{name: `word\media\start.js`}, entry{name: "seite.html"}), []string{reasonZipRisky + "start.js, seite.html"}},
		{"brief.docx", makeZip(t, types, entry{name: "word/vbaProject.bin"}, entry{name: "word/embeddings/a.exe"}), []string{reasonMacro, reasonZipRisky + "a.exe"}},
	} {
		r := attach(t, c.name, c.data)
		if got := r.Attachments[0]; !slices.Equal(got.Reasons, c.want) || got.Risky != (len(c.want) > 0) {
			t.Errorf("%s: %q, erwartet %q", c.name, got.Reasons, c.want)
		}
	}
	// Die nachgeladene Adresse wird wie ein Link behandelt, ihre Domain geprüft.
	r := attach(t, "brief.docx", makeZip(t, types, rel("attachedTemplate", "https://boese.example.com/a.dotm", "External")))
	if v := value(r, "boese.example.com"); v == nil || !v.Default || !hasWarning(r, "risky_attachment") {
		t.Errorf("Domain der Vorlage fehlt: %+v %+v", r.Values, r.Warnings)
	}
}

// makeBomb baut ein Dokument mit parts Teilen, die entpackt je mib MiB groß
// sind. Der Inhalt wird stückweise und nur einmal gepackt, so braucht der Test
// selbst kaum Speicher (er läuft auch im Docker-Build auf kleinen Servern).
func makeBomb(t testing.TB, parts, mib int) []byte {
	t.Helper()
	var packed, out bytes.Buffer
	sum := crc32.NewIEEE()
	fw, err := flate.NewWriter(&packed, flate.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	chunk := bytes.Repeat([]byte(" "), 1<<20)
	for range mib {
		sum.Write(chunk)
		if _, err := fw.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}
	w := zip.NewWriter(&out)
	if _, err := w.Create("[Content_Types].xml"); err != nil {
		t.Fatal(err)
	}
	for i := range parts {
		f, err := w.CreateRaw(&zip.FileHeader{
			Name: fmt.Sprintf("word/_rels/%d.rels", i), Method: zip.Deflate, CRC32: sum.Sum32(),
			CompressedSize64: uint64(packed.Len()), UncompressedSize64: uint64(mib) << 20,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(packed.Bytes()); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// Ein Anhang darf weder viel Speicher noch viel Zeit kosten.
func TestInspectLimits(t *testing.T) {
	files := map[string][]byte{
		"bombe.docx": makeBomb(t, 50, 20),
		"viele.zip":  bytes.Repeat([]byte("PK\x01\x02"), 4<<20),
		"ole.doc":    append(slices.Clone(oleMagic), bytes.Repeat([]byte{4, 0, 1}, 5<<20)...),
	}
	files["viele.zip"] = append([]byte("PK\x03\x04"), files["viele.zip"]...)
	for name, data := range files {
		start := time.Now()
		p := &parser{opt: testOpt, zipLeft: maxZipEntries, xmlLeft: maxXMLTotal, rep: &Report{}}
		got := p.inspect(name, data)
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s dauerte %v", name, d)
		}
		if name != "ole.doc" && !slices.Contains(got, reasonUnclear) {
			t.Errorf("%s: Grenze nicht gemeldet: %q", name, got)
		}
		if p.xmlLeft < -1 || p.zipLeft < 0 {
			t.Errorf("%s: Budget überschritten: %d %d", name, p.xmlLeft, p.zipLeft)
		}
	}
}

func FuzzInspect(f *testing.F) {
	types := entry{name: "[Content_Types].xml", body: "<Types/>"}
	f.Add("a.docx", makeZip(f, types, rel("attachedTemplate", "http://example.com/a", "External"), entry{name: "word/vbaProject.bin"}))
	f.Add("a.zip", makeZip(f, entry{name: "a.exe", flags: 1}))
	f.Add("a.doc", makeOLE(map[string]byte{"_VBA_PROJECT": 2, "EncryptedPackage": 2}))
	f.Add("a.pdf", makePE())
	f.Fuzz(func(t *testing.T, name string, data []byte) {
		p := &parser{opt: testOpt, lim: DefaultLimits, links: map[string]*Link{}, notes: map[string]bool{}, zipLeft: maxZipEntries, xmlLeft: maxXMLTotal, rep: &Report{}}
		p.inspect(name, data)
		if p.xmlLeft < -1 || p.zipLeft < 0 {
			t.Fatalf("Budget überschritten: %d %d", p.xmlLeft, p.zipLeft)
		}
	})
}

func TestDisplayNameTricks(t *testing.T) {
	for from, want := range map[string]string{
		`"chef@firma.de" <x92@gmail.com>`:               "from_name_address",
		`chef@firma.de <x92@gmail.com>`:                 "from_name_address",
		`"Max Muster (max@bank.example.com)" <x@a.de>`:  "from_name_address",
		"\"chef\uff20firma.de\" <x92@gmail.com>":        "from_name_address",
		`=?utf-8?q?chef=40firma=2Ede?= <x92@gmail.com>`: "from_name_address",
		`"IT-Service firma.de" <x92@gmail.com>`:         "from_name_internal",
		`"Max Muster" <max@gmail.com>`:                  "",
		`"max@gmail.com" <max@gmail.com>`:               "",
		`"info@example.com" <noreply@mail.example.com>`: "",
		`"max@example.com" <newsletter@example.com>`:    "",
		`"Booking.com" <noreply@mailer.example.com>`:    "",
		`"Team firma.de" <it@firma.de>`:                 "",
		`x92@gmail.com`:                                 "",
	} {
		r, err := Parse([]byte("From: "+from+"\nSubject: x\n\nHallo\n"), testOpt, DefaultLimits)
		if err != nil {
			t.Fatal(err)
		}
		if r.FromDomain == "" {
			t.Errorf("%s: Absender nicht gelesen", from)
		}
		for _, code := range []string{"from_name_address", "from_name_internal"} {
			if hasWarning(r, code) != (code == want) {
				t.Errorf("%s: %s falsch, erwartet %q (%+v)", from, code, want, r.Warnings)
			}
		}
	}
}
