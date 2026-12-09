package server

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"os"
	"osint-check/internal/mailauth"
	"strings"
	"testing"

	"osint-check/internal/mail"
)

func asMail(r *http.Request) { r.Header.Set("Content-Type", "message/rfc822") }

func TestMailAnalysis(t *testing.T) {
	s := build(t, Options{})
	eml, err := os.ReadFile("../mail/testdata/phishing.eml")
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)

	w := authenticatedRequest(s, "POST", "/api/mail", local, string(eml), asMail)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	var rep mail.Report
	if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil || rep.FromDomain != "paypal.com" || len(rep.Values) == 0 {
		t.Fatalf("Bericht: %v %+v", err, rep)
	}
	// Das Log enthält nur Mengen, keine Inhalte der Mail.
	for _, secret := range []string{"Konto", "paypal", "185.220.101.7", "noah"} {
		if strings.Contains(strings.ToLower(logs.String()), strings.ToLower(secret)) {
			t.Fatalf("Log enthält %q: %s", secret, logs.String())
		}
	}
	if !strings.Contains(logs.String(), "Mail analysiert") {
		t.Fatalf("Log: %s", logs.String())
	}
}

func TestMailAnalysisGuards(t *testing.T) {
	s := build(t, Options{})
	eml, _ := os.ReadFile("../mail/testdata/phishing.eml")
	// Ohne Anmeldung.
	if w := req(s, "POST", "/api/mail", local, string(eml), asMail); w.Code != http.StatusUnauthorized {
		t.Fatalf("ohne Anmeldung: %d", w.Code)
	}
	// Falscher Inhaltstyp, z. B. ein einfaches Formular einer fremden Seite.
	if w := authenticatedRequest(s, "POST", "/api/mail", local, string(eml), func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }); w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("Inhaltstyp: %d", w.Code)
	}
	// Fremde Herkunft.
	if w := authenticatedRequest(s, "POST", "/api/mail", local, string(eml), func(r *http.Request) {
		asMail(r)
		r.Header.Set("Origin", "https://evil.example")
	}); w.Code != http.StatusForbidden {
		t.Fatalf("fremde Herkunft: %d", w.Code)
	}
	// Keine Mail.
	if w := authenticatedRequest(s, "POST", "/api/mail", local, "nur Text ohne Kopfzeilen", asMail); w.Code != 400 || !strings.Contains(w.Body.String(), "not_mail") {
		t.Fatalf("keine Mail: %d %s", w.Code, w.Body.String())
	}
	// Zu groß: über 25 MB wird abgelehnt, bevor geparst wird.
	big := "From: a@b.de\r\n\r\n" + strings.Repeat("x", int(mail.DefaultLimits.MaxSize))
	if w := authenticatedRequest(s, "POST", "/api/mail", local, big, asMail); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("zu groß: %d", w.Code)
	}
	// Andere Endpunkte behalten ihre kleine Grenze.
	if w := authenticatedRequest(s, "POST", "/api/check", local, `{"input":"`+strings.Repeat("a", 2<<20)+`"}`, nil); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("Grenze für /api/check: %d", w.Code)
	}
}

func TestMailAnalysisConcurrencyLimit(t *testing.T) {
	s := build(t, Options{})
	s.mailSlots <- struct{}{}
	s.mailSlots <- struct{}{}
	eml, _ := os.ReadFile("../mail/testdata/phishing.eml")
	if w := authenticatedRequest(s, "POST", "/api/mail", local, string(eml), asMail); w.Code != http.StatusTooManyRequests {
		t.Fatalf("dritte gleichzeitige Analyse: %d", w.Code)
	}
	<-s.mailSlots
	if w := authenticatedRequest(s, "POST", "/api/mail", local, string(eml), asMail); w.Code != 200 {
		t.Fatalf("nach Freigabe: %d", w.Code)
	}
}

func TestMailValuesRoundTripThroughCheck(t *testing.T) {
	s := build(t, Options{})
	for _, name := range []string{"phishing.eml", "html.eml", "attachments.eml"} {
		eml, _ := os.ReadFile("../mail/testdata/" + name)
		w := authenticatedRequest(s, "POST", "/api/mail", local, string(eml), asMail)
		var rep mail.Report
		if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		var input []string
		for _, v := range rep.Values {
			input = append(input, v.Value) // alle, auch die URLs
		}
		body, _ := json.Marshal(map[string]any{"input": strings.Join(input, "\n")})
		w = authenticatedRequest(s, "POST", "/api/check", local, string(body), nil)
		var job struct {
			Items []struct {
				Indicator struct {
					Value string `json:"value"`
				} `json:"indicator"`
			} `json:"items"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &job); err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for _, it := range job.Items {
			got[it.Indicator.Value] = true
		}
		for _, v := range rep.Values {
			if !got[v.Value] {
				t.Errorf("%s: Wert %q kommt in der Prüfung anders an", name, v.Value)
			}
		}
	}
}

func TestMailDKIMSwitch(t *testing.T) {
	eml, err := os.ReadFile("../mail/testdata/phishing.eml")
	if err != nil {
		t.Fatal(err)
	}
	var asked []string
	lookup := func(ctx context.Context, name string) ([]string, error) {
		asked = append(asked, name)
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	for _, on := range []bool{false, true} {
		asked = nil
		s := build(t, Options{MailDKIM: on, MailLookup: lookup})
		w := authenticatedRequest(s, "POST", "/api/mail", local, string(eml), asMail)
		var out struct {
			Subject string           `json:"subject"`
			Verify  *mailauth.Result `json:"verify"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Subject == "" {
			t.Fatalf("%v %s", err, w.Body.String())
		}
		switch {
		case !on && (out.Verify != nil || len(asked) != 0):
			t.Errorf("abgeschaltet: Prüfung lief trotzdem (%v)", asked)
		case on && (out.Verify == nil || out.Verify.FromDomain != "paypal.com" || out.Verify.Sender != mailauth.SenderNotConfirmed):
			t.Errorf("eingeschaltet: %+v", out.Verify)
		case on && (len(asked) == 0 || !strings.HasSuffix(asked[0], "paypal.com")):
			t.Errorf("DNS-Abfragen: %v", asked)
		}
	}
}
