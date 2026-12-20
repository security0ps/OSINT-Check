package sources

import (
	"context"
	"errors"
	"strings"
	"testing"

	"osint-check/internal/ioc"
)

// 1.7.0: Eine fehlerhafte Antwort eines Dienstes darf nie als Ergebnis
// (sauber, nicht gefunden, bekannt …) durchgehen, sondern ist ein Fehler der
// Quelle. Alle Antworten sind nachgestellt, es gibt keine echten Abfragen.
func TestMalformedAnswersAreErrors(t *testing.T) {
	type adapter struct {
		name, base string
		check      func(context.Context, *Client, string, ioc.Indicator) (Finding, error)
		in         string
	}
	feodo := newFeodo()
	adapters := []adapter{
		{"VirusTotal", "https://www.virustotal.com/api/v3", checkVT, "evil.com"},
		{"AbuseIPDB", "https://api.abuseipdb.com/api/v2", checkAbuseIPDB, "198.51.100.7"},
		{"urlscan", "https://urlscan.io/api/v1", checkURLScan, "evil.com"},
		{"URLhaus", "https://urlhaus-api.abuse.ch/v1", checkURLhaus, "evil.com"},
		{"MalwareBazaar", "https://mb-api.abuse.ch/api/v1", checkBazaar, sha},
		{"ThreatFox", "https://threatfox-api.abuse.ch/api/v1", checkThreatFox, "evil.com"},
		{"OTX", "https://otx.alienvault.com/api/v1", checkOTX, "evil.com"},
		{"CIRCL", "https://hashlookup.circl.lu", checkCIRCL, sha},
		{"Feodo", "https://feodotracker.abuse.ch", feodo.Check, "198.51.100.7"},
	}
	bodies := map[string]string{
		"leeres Objekt":     `{}`,
		"null":              `null`,
		"Text":              `"ok"`,
		"HTML-Fehlerseite":  `<html><body>Proxy error</body></html>`,
		"abgeschnitten":     `{"data":{"attributes":{"last_analysis_stats":{"malicious":`,
		"falscher Datentyp": `{"data":"x","results":"x","pulse_info":"x","query_status":7}`,
	}
	for _, a := range adapters {
		for name, body := range bodies {
			if a.name == "Feodo" {
				feodo = newFeodo() // Liste nicht aus dem Cache
				a.check = feodo.Check
			}
			c, _ := fake(t, a.base, 200, body)
			f, err := a.check(context.Background(), c, "KEY", ind(t, a.in))
			if err == nil {
				t.Errorf("%s, %s: als %q gewertet statt als Fehler", a.name, name, f.Verdict)
			}
		}
		for code, want := range map[int]error{401: ErrUnauthorized, 403: ErrUnauthorized, 429: ErrRateLimited, 500: nil, 502: nil, 503: nil} {
			if a.name == "Feodo" {
				feodo = newFeodo()
				a.check = feodo.Check
			}
			c, _ := fake(t, a.base, code, `{"error":"x"}`)
			f, err := a.check(context.Background(), c, "KEY", ind(t, a.in))
			if err == nil || (want != nil && !errors.Is(err, want)) {
				t.Errorf("%s, HTTP %d: %q, Fehler %v", a.name, code, f.Verdict, err)
			}
		}
	}
}

// Treffer, die zu einem anderen Hash gehören, sind Fehler und kein Ergebnis.
func TestOtherHashIsError(t *testing.T) {
	other := "0000000000000000000000000000000000000000000000000000000000000000"
	c, _ := fake(t, "https://hashlookup.circl.lu", 200, `{"SHA-256":"`+other+`","KnownMalicious":"misp","hashlookup:trust":50}`)
	if f, err := checkCIRCL(context.Background(), c, "", ind(t, sha)); !errors.Is(err, errOtherIndicator) {
		t.Errorf("CIRCL: %+v %v", f, err)
	}
	c, _ = fake(t, "https://hashlookup.circl.lu", 200, `{"FileName":"cmd.exe","hashlookup:trust":75}`)
	if f, err := checkCIRCL(context.Background(), c, "", ind(t, sha)); err == nil {
		t.Errorf("CIRCL ohne Hash: %+v", f)
	}
	c, _ = fake(t, "https://mb-api.abuse.ch/api/v1", 200, `{"query_status":"ok","data":[{"sha256_hash":"`+other+`","signature":"X"}]}`)
	if f, err := checkBazaar(context.Background(), c, "K", ind(t, sha)); !errors.Is(err, errOtherIndicator) {
		t.Errorf("MalwareBazaar: %+v %v", f, err)
	}
	c, _ = fake(t, "https://mb-api.abuse.ch/api/v1", 200, `{"query_status":"ok","data":[{"sha256_hash":"`+strings.ToUpper(sha)+`","signature":"X"}]}`)
	if f, err := checkBazaar(context.Background(), c, "K", ind(t, sha)); err != nil || f.Verdict != Malicious {
		t.Errorf("MalwareBazaar passend: %+v %v", f, err)
	}
}
