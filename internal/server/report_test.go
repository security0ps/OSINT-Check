package server

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestPrintReportMasksMail baut den Mail-Teil des PDF-Berichts mit dem echten
// Code aus app.js. Ohne Node (z. B. im Docker-Build) wird er übersprungen.
func TestPrintReportMasksMail(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node nicht vorhanden")
	}
	src, err := os.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	cut := func(from, to string) string {
		_, rest, ok := strings.Cut(string(src), from)
		body, _, ok2 := strings.Cut(rest, to)
		if !ok || !ok2 {
			t.Fatalf("Abschnitt nicht gefunden: %q", from)
		}
		return from + body
	}
	js := cut("  const mdClean = ", "\n") + "\n" +
		cut("  const defangText = ", "  const utc = ") +
		cut("  function printMail(", "\n  }\n") + "\n  }\n" + `
const t = (de) => de, message = (v) => v, formatSize = (n) => n + ' B', authNote = () => '';
const lines = [];
const add = (parent, tag, cls, text) => { if (text) lines.push(text); return {}; };
const mail = {
  subject: 'x', from: 'max.muster@firma.example', reply_to: [], auth: { found: false },
  warnings: [{ level: 'warn', text: 'Hinweis', detail: 'max.muster@firma.example' }], notes: [],
  attachments: [{ name: 'a.zip', size: 1, sha256: 'ab', risky: true, reasons: [
    'Enthält Makros',
    'Enthält riskante Dateien: max.muster@firma.example.exe, start.js',
    'Test: https://portal.example/a?token=geheim#abschnitt'] }],
  links: [],
};
printMail({}, add, (parent, k, v) => lines.push(v));
console.log(lines.join('\n'));`
	out, err := exec.Command(node, "-e", js).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	got := string(out)
	for _, bad := range []string{"muster", "geheim", "abschnitt", "https://"} {
		if strings.Contains(got, bad) {
			t.Errorf("%q steht im Bericht:\n%s", bad, got)
		}
	}
	for _, want := range []string{"Enthält Makros", "m…[@]firma.example.exe, start.js", "hxxps://portal.example/a?token=…#…"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q fehlt im Bericht:\n%s", want, got)
		}
	}
}
