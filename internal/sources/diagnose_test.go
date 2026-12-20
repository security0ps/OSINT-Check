package sources

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Alle Fälle laufen lokal: eigene Testserver, geschlossene Ports und die
// reservierte Endung .invalid. Es gibt keine Anfragen an echte Dienste.

func closedPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

func TestTransportErrorClasses(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer tlsSrv.Close()
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer slow.Close()

	for _, tc := range []struct {
		name, url, class string
		timeout          time.Duration
	}{
		{"selbstsigniertes Zertifikat", tlsSrv.URL, ClassTLS, 0},
		{"Port geschlossen", "http://" + closedPort(t) + "/", ClassUnreachable, 0},
		{"Name unbekannt", "https://osint-check-test.invalid/", ClassDNS, 0},
		{"Zeitüberschreitung", slow.URL, ClassTimeout, 200 * time.Millisecond},
	} {
		ctx := context.Background()
		if tc.timeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, tc.timeout)
			defer cancel()
		}
		tr := defaultTransport().(*http.Transport)
		tr.Proxy = nil // unabhängig von Proxy-Variablen der Testumgebung
		_, _, err := NewClient(tr).do(ctx, http.MethodGet, tc.url, nil, nil)
		if got := ErrorClass(err); got != tc.class {
			t.Errorf("%s: Klasse %q, erwartet %q (%v)", tc.name, got, tc.class, err)
		}
	}
}

// Der Proxy darf in keiner Meldung erscheinen, auch nicht mit Zugangsdaten.
func TestProxyErrorsHideProxy(t *testing.T) {
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusProxyAuthRequired)
	}))
	defer refusing.Close()
	for name, proxy := range map[string]string{
		"Proxy lehnt ab":         "http://geheim:passwort@" + strings.TrimPrefix(refusing.URL, "http://"),
		"Proxy nicht erreichbar": "http://geheim:passwort@" + closedPort(t),
	} {
		pu, _ := url.Parse(proxy)
		tr := defaultTransport().(*http.Transport)
		tr.Proxy = http.ProxyURL(pu)
		_, _, err := NewClient(tr).do(context.Background(), http.MethodGet, "https://dienst.example/api?key=GEHEIM", nil, nil)
		if ErrorClass(err) != ClassProxy {
			t.Errorf("%s: %q (%v)", name, ErrorClass(err), err)
		}
		msg := err.Error()
		for _, secret := range []string{pu.Host, "geheim", "passwort", "GEHEIM", "/api"} {
			if strings.Contains(msg, secret) {
				t.Errorf("%s: Meldung %q enthält %q", name, msg, secret)
			}
		}
	}
}

func TestHTTPErrorClasses(t *testing.T) {
	for code, class := range map[int]string{401: ClassInvalidKey, 403: ClassPermission, 429: ClassRateLimit, 500: ClassServiceError, 503: ClassServiceError, 418: ClassMalformed} {
		err := httpError(code)
		if ErrorClass(err) != class {
			t.Errorf("HTTP %d: %q", code, ErrorClass(err))
		}
		if (code == 401 || code == 403) != errors.Is(err, ErrUnauthorized) || (code == 429) != errors.Is(err, ErrRateLimited) {
			t.Errorf("HTTP %d: falsche Fehlerart %v", code, err)
		}
	}
	if ErrorClass(statusError("ThreatFox", "unknown_auth_key")) != ClassInvalidKey || ErrorClass(statusError("ThreatFox", "illegal_search_term")) != ClassMalformed {
		t.Error("abuse.ch-Status falsch eingeordnet")
	}
	wrapped := errors.Join(ErrKeyUnverified, httpError(503))
	if ErrorClass(wrapped) != ClassServiceError {
		t.Error("verpackter Fehler verliert die Klasse")
	}
}

// Die Verbindungstests senden nur feste Testwerte.
func TestConnectionTestsUseFixedValues(t *testing.T) {
	c, got := fake(t, "https://mb-api.abuse.ch/api/v1", 200, `{"query_status":"hash_not_found"}`)
	if err := testBazaar(context.Background(), c, "K"); err != nil || !strings.Contains(got.Body, testHash) {
		t.Errorf("MalwareBazaar: %v %q", err, got.Body)
	}
	c, _ = fake(t, "https://mb-api.abuse.ch/api/v1", 200, `{"query_status":"unknown_auth_key"}`)
	if err := testBazaar(context.Background(), c, "K"); ErrorClass(err) != ClassInvalidKey {
		t.Errorf("MalwareBazaar abgelehnt: %v", err)
	}
	c, got = fake(t, "https://threatfox-api.abuse.ch/api/v1", 200, `{"query_status":"no_result"}`)
	if err := testThreatFox(context.Background(), c, "K"); err != nil || !strings.Contains(got.Body, "example.com") {
		t.Errorf("ThreatFox: %v %q", err, got.Body)
	}
	c, _ = fake(t, "https://threatfox-api.abuse.ch/api/v1", 200, `{}`)
	if err := testThreatFox(context.Background(), c, "K"); ErrorClass(err) != ClassMalformed {
		t.Errorf("ThreatFox leer: %v", err)
	}
	c, got = fake(t, "https://hashlookup.circl.lu", 200, `{"hashlookup-version":"1.2"}`)
	if err := testCIRCL(context.Background(), c, ""); err != nil || got.Path != "/info" {
		t.Errorf("CIRCL: %v %s", err, got.Path)
	}
	c, _ = fake(t, "https://hashlookup.circl.lu", 200, `{}`)
	if err := testCIRCL(context.Background(), c, ""); err == nil {
		t.Error("CIRCL leer ohne Fehler")
	}
}

func TestFeodoDownloadState(t *testing.T) {
	src := newFeodo()
	if f := src.Download(); !f.Attempt.IsZero() {
		t.Fatal("ohne Abruf schon ein Stand")
	}
	c, _ := fake(t, "https://feodotracker.abuse.ch", 503, ``)
	if err := src.Test(context.Background(), c, ""); err == nil {
		t.Fatal("Störung ohne Fehler")
	}
	if f := src.Download(); f.Class != ClassServiceError || !f.Success.IsZero() {
		t.Fatalf("%+v", f)
	}
	c, _ = fake(t, "https://feodotracker.abuse.ch", 200, `[]`)
	if err := src.Test(context.Background(), c, ""); err != nil {
		t.Fatal(err)
	}
	if f := src.Download(); f.Class != "" || f.Success.IsZero() {
		t.Fatalf("%+v", f)
	}
}
