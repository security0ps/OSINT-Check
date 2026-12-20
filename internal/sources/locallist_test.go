package sources

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"osint-check/internal/ioc"
)

const mispSample = "\xef\xbb\xbf# MISP-Export\n" +
	"275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F\n" +
	"\n" +
	"44d88612fea8a8f36de82e1278abb02f,Event 42,EICAR\n" +
	"198.51.100.7\n" +
	"203.0.113.0/24\n" +
	"https://evil.example/payload.exe\n" +
	"bad-domain.example\n" +
	"10.0.0.5\n" +
	"kein Indikator hier\n"

func listServer(t *testing.T, body *atomic.Value, hits *atomic.Int32, wantAuth string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if wantAuth != "" && r.Header.Get("Authorization") != wantAuth {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		b, _ := body.Load().(string)
		if b == "!500" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(b))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func classify(t *testing.T, v string) ioc.Indicator {
	t.Helper()
	in, ok := ioc.Classify(v, ioc.Options{InternalDomains: []string{"firma.de"}})
	if !ok {
		t.Fatalf("nicht erkannt: %s", v)
	}
	return in
}

func TestLocalListMatches(t *testing.T) {
	var body atomic.Value
	body.Store(mispSample)
	var hits atomic.Int32
	srv := listServer(t, &body, &hits, "")
	src, err := NewLocalList(ListConfig{ID: "misp-hashes", Name: "MISP Hashwerte", URL: srv.URL + "/blockliste/Hashwerte.txt", Group: "misp"})
	if err != nil {
		t.Fatal(err)
	}
	if src.ID != "liste-misp-hashes" || src.Group != "liste:misp" || !src.Local {
		t.Fatalf("Quelle falsch beschrieben: %+v", src)
	}
	c := NewClient(nil)
	cases := []struct {
		value string
		hit   bool
		via   string
	}{
		{"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", true, ""},
		{"44D88612FEA8A8F36DE82E1278ABB02F", true, ""},
		{"198.51.100.7", true, ""},
		{"203.0.113.99", true, "Netz 203.0.113.0/24"},
		{"198.51.100.8", false, ""},
		{"http://evil.example/payload.exe", true, ""},
		{"https://bad-domain.example/login", true, "Host bad-domain.example"},
		{"bad-domain.example", true, ""},
		{"10.0.0.5", true, ""},
		{"good.example", false, ""},
	}
	for _, tc := range cases {
		f, err := src.Check(context.Background(), c, "", classify(t, tc.value))
		if err != nil {
			t.Fatalf("%s: %v", tc.value, err)
		}
		if (f.Verdict == Malicious) != tc.hit {
			t.Errorf("%s: Verdict %s, Treffer erwartet: %v", tc.value, f.Verdict, tc.hit)
		}
		via := ""
		for _, kv := range f.Details {
			if kv.K == "Treffer über" {
				via = kv.V
			}
		}
		if via != tc.via {
			t.Errorf("%s: Treffer über %q, erwartet %q", tc.value, via, tc.via)
		}
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("Liste %d-mal geladen, erwartet einmal", n)
	}
}

func TestLocalListStaleAndError(t *testing.T) {
	var body atomic.Value
	body.Store("198.51.100.7\n")
	var hits atomic.Int32
	srv := listServer(t, &body, &hits, "")
	src, _ := NewLocalList(ListConfig{ID: "ips", URL: srv.URL, RefreshMinutes: 1})
	c := NewClient(nil)
	in := classify(t, "198.51.100.7")
	if _, err := src.Check(context.Background(), c, "", in); err != nil {
		t.Fatal(err)
	}
	// Liste als abgelaufen markieren, Server fällt aus: alter Stand mit Hinweis.
	src2, _ := NewLocalList(ListConfig{ID: "ips2", URL: srv.URL, RefreshMinutes: 1})
	body.Store("!500")
	if _, err := src2.Check(context.Background(), c, "", in); err == nil || !strings.Contains(err.Error(), "Lokale Liste konnte nicht geladen werden") {
		t.Fatalf("ohne früheren Stand muss ein Fehler kommen, bekam %v", err)
	}
	body.Store("nur Text\nnoch mehr Text\n")
	src3, _ := NewLocalList(ListConfig{ID: "leer", URL: srv.URL})
	if _, err := src3.Check(context.Background(), c, "", in); err == nil || !strings.Contains(err.Error(), "keine erkennbaren Werte") {
		t.Fatalf("Liste ohne Werte muss auffallen, bekam %v", err)
	}
}

func TestLocalListAuthAndVerdict(t *testing.T) {
	var body atomic.Value
	body.Store("198.51.100.7\n")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "geheim" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("OSINT_MISP_KEY", "geheim")
	// Mit Token nur über https.
	if _, err := NewLocalList(ListConfig{ID: "allow", URL: strings.Replace(srv.URL, "https://", "http://", 1), AuthEnv: "OSINT_MISP_KEY"}); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("auth_env mit http:// muss abgelehnt werden: %v", err)
	}
	src, err := NewLocalList(ListConfig{ID: "allow", URL: srv.URL, Verdict: "clean", AuthEnv: "OSINT_MISP_KEY"})
	if err != nil {
		t.Fatal(err)
	}
	f, err := src.Check(context.Background(), NewClient(srv.Client().Transport), "", classify(t, "198.51.100.7"))
	if err != nil || f.Verdict != Clean {
		t.Fatalf("%v %v", f.Verdict, err)
	}
}

func TestLocalListConfigValidation(t *testing.T) {
	bad := []ListConfig{
		{ID: "Gross", URL: "http://x/a.txt"},
		{ID: "a", URL: "ftp://x/a.txt"},
		{ID: "a", URL: "http://user:pw@x/a.txt"},
		{ID: "a", URL: "http://x/a.txt", Verdict: "boese"},
		{ID: "a", URL: "http://x/a.txt", RefreshMinutes: -1},
		{ID: "a", URL: "https://x/a.txt", AuthEnv: "FEHLT_SICHER_NICHT_GESETZT"},
	}
	for _, lc := range bad {
		if _, err := NewLocalList(lc); err == nil {
			t.Errorf("Konfiguration %+v hätte abgelehnt werden müssen", lc)
		}
	}
}

func TestLocalListUsesLastVersionWhenServerFails(t *testing.T) {
	var body atomic.Value
	body.Store("198.51.100.7\n")
	var hits atomic.Int32
	srv := listServer(t, &body, &hits, "")
	l := &localList{name: "MISP", url: srv.URL, refresh: time.Minute, verdict: Malicious}
	c := NewClient(nil)
	in := classify(t, "198.51.100.7")
	if f, err := l.check(context.Background(), c, "", in); err != nil || f.Verdict != Malicious || len(f.Warnings) != 0 {
		t.Fatalf("%+v %v", f, err)
	}
	body.Store("!500")
	l.mu.Lock()
	l.fetched = l.fetched.Add(-2 * time.Minute)
	l.mu.Unlock()
	f, err := l.check(context.Background(), c, "", in)
	if err != nil || f.Verdict != Malicious || len(f.Warnings) != 1 {
		t.Fatalf("alter Stand mit Hinweis erwartet: %+v %v", f, err)
	}
	// Innerhalb einer Minute kein erneuter Abruf, der Webserver wird geschont.
	before := hits.Load()
	if _, err := l.check(context.Background(), c, "", in); err != nil || hits.Load() != before {
		t.Fatalf("erneuter Abruf zu früh: %v", err)
	}
	l.mu.Lock()
	l.fetched = l.fetched.Add(-listMaxAge)
	l.tried = time.Time{}
	l.mu.Unlock()
	if _, err := l.check(context.Background(), c, "", in); err == nil {
		t.Fatal("ein Tag alter Stand darf nicht mehr verwendet werden")
	}
}

func TestLocalListAsksOnlyForContainedTypes(t *testing.T) {
	var body atomic.Value
	body.Store("44d88612fea8a8f36de82e1278abb02f\n")
	var hits atomic.Int32
	srv := listServer(t, &body, &hits, "")
	src, _, err := LoadLocalList(context.Background(), NewClient(nil), ListConfig{ID: "hashes", URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if !src.Supports(ioc.MD5) || src.Supports(ioc.URL) || src.Supports(ioc.IPv4) || src.Supports(ioc.SHA256) {
		t.Fatal("Hashliste fragt falsche Typen")
	}
	body.Store("bad.example\n")
	dom, _, err := LoadLocalList(context.Background(), NewClient(nil), ListConfig{ID: "domains", URL: srv.URL})
	if err != nil || !dom.Supports(ioc.Domain) || !dom.Supports(ioc.URL) || dom.Supports(ioc.MD5) {
		t.Fatalf("Domainliste: %v", err)
	}
	fresh, _ := NewLocalList(ListConfig{ID: "neu", URL: srv.URL})
	if !fresh.Supports(ioc.MD5) || !fresh.Supports(ioc.URL) {
		t.Fatal("ungeladene Liste muss jeden Typ annehmen")
	}
}

// expire markiert die geladene Liste als abgelaufen, ohne zu warten.
func expire(l *localList) {
	l.mu.Lock()
	l.fetched = l.fetched.Add(-l.refresh - time.Second)
	l.mu.Unlock()
}

func newTestList(t *testing.T, url string) (*Source, *localList) {
	t.Helper()
	src, l, err := newLocalList(ListConfig{ID: "test", Name: "Test", URL: url})
	if err != nil {
		t.Fatal(err)
	}
	return src, l
}

func TestEmptyListRefreshesWhenExpired(t *testing.T) {
	var body atomic.Value
	body.Store("")
	var hits atomic.Int32
	srv := listServer(t, &body, &hits, "")
	src, l := newTestList(t, srv.URL)
	c := NewClient(nil)
	in := classify(t, "8.8.4.4")
	if f, err := src.Check(context.Background(), c, "", in); err != nil || f.Verdict != NotFound {
		t.Fatalf("leere Liste: %+v %v", f, err)
	}
	if src.Supports(ioc.IPv4) {
		t.Fatal("eine frisch geladene leere Liste muss keine Typen anbieten")
	}
	body.Store("8.8.4.4\n")
	expire(l)
	if !src.Supports(ioc.IPv4) {
		t.Fatal("eine abgelaufene leere Liste muss neu geladen werden können")
	}
	if f, err := src.Check(context.Background(), c, "", in); err != nil || f.Verdict != Malicious {
		t.Fatalf("nach dem Nachladen: %+v %v", f, err)
	}
	if !src.Supports(ioc.IPv4) || src.Supports(ioc.MD5) {
		t.Fatal("Typen nach dem Nachladen falsch")
	}
}

func TestHashListGainsNewTypes(t *testing.T) {
	var body atomic.Value
	body.Store("44d88612fea8a8f36de82e1278abb02f\n")
	var hits atomic.Int32
	srv := listServer(t, &body, &hits, "")
	src, l := newTestList(t, srv.URL)
	c := NewClient(nil)
	if _, err := src.Check(context.Background(), c, "", classify(t, "44d88612fea8a8f36de82e1278abb02f")); err != nil {
		t.Fatal(err)
	}
	if src.Supports(ioc.IPv4) || src.Supports(ioc.Domain) {
		t.Fatal("reine Hashliste darf vor Ablauf keine IPs oder Domains anbieten")
	}
	body.Store("44d88612fea8a8f36de82e1278abb02f\n8.8.4.4\nneu-gelistet.com\n")
	expire(l)
	// Nur IPs und Domains werden geprüft, kein Hash: Das Nachladen darf
	// trotzdem nicht von den alten Typen abhängen.
	for _, v := range []string{"8.8.4.4", "neu-gelistet.com"} {
		in := classify(t, v)
		if !src.Supports(in.Type) {
			t.Fatalf("%s: abgelaufene Liste muss gefragt werden", v)
		}
		if f, err := src.Check(context.Background(), c, "", in); err != nil || f.Verdict != Malicious {
			t.Fatalf("%s: %+v %v", v, f, err)
		}
	}
}

// slowServer liefert die Liste erst nach delay und zählt die Abrufe.
func slowServer(t *testing.T, body string, delay time.Duration, hits *atomic.Int32) string {
	t.Helper()
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		select {
		case <-time.After(delay):
		case <-release:
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(func() { close(release); srv.Close() })
	return srv.URL
}

func TestConcurrentChecksDownloadOnce(t *testing.T) {
	var hits atomic.Int32
	src, _ := newTestList(t, slowServer(t, "8.8.4.4\n", 300*time.Millisecond, &hits))
	c := NewClient(nil)
	in := classify(t, "8.8.4.4")
	var wg sync.WaitGroup
	var wrong atomic.Int32
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if f, err := src.Check(context.Background(), c, "", in); err != nil || f.Verdict != Malicious {
				wrong.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := hits.Load(); n != 1 {
		t.Fatalf("Liste %d-mal geladen, erwartet einmal", n)
	}
	if wrong.Load() != 0 {
		t.Fatalf("%d Prüfungen ohne Treffer oder mit Fehler", wrong.Load())
	}
}

func TestSlowDownloadDoesNotBlockStatus(t *testing.T) {
	var hits atomic.Int32
	src, l := newTestList(t, slowServer(t, "8.8.4.4\n", 2*time.Second, &hits))
	c := NewClient(nil)
	go func() { _, _ = src.Check(context.Background(), c, "", classify(t, "8.8.4.4")) }()
	for hits.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	start := time.Now()
	_ = src.ListStatus()
	_ = src.Supports(ioc.IPv4)
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Fatalf("Status und Typprüfung warteten %v auf den Download", d)
	}
	// Ein zweiter Aufrufer wartet, aber nur so lange wie sein Kontext erlaubt.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start = time.Now()
	if _, _, _, err := l.load(ctx, c, false); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("wartender Aufrufer: %v", err)
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("wartender Aufrufer hat den Abbruch ignoriert (%v)", d)
	}
	if hits.Load() != 1 {
		t.Fatalf("zweiter Download gestartet: %d", hits.Load())
	}
}

func TestCancelledLoaderLetsWaiterRetry(t *testing.T) {
	var hits atomic.Int32
	_, l := newTestList(t, slowServer(t, "8.8.4.4\n", 200*time.Millisecond, &hits))
	c := NewClient(nil)
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, _, _, err := l.load(ctx, c, false); first <- err }()
	for hits.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	second := make(chan error, 1)
	go func() { _, _, _, err := l.load(context.Background(), c, false); second <- err }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatalf("abgebrochener Download: %v", err)
	}
	if err := <-second; err != nil {
		t.Fatalf("Wartender muss selbst laden: %v", err)
	}
	if st := l.status(); st.Error != "" || st.Entries != 1 {
		t.Fatalf("Abbruch darf nicht als Fehler der Liste gelten: %+v", st)
	}
}

func TestSecretsNotInErrors(t *testing.T) {
	const tok = "GEHEIMTOKEN123"
	for _, u := range []string{
		"https://feeds.example:8443/" + tok + "/liste.txt?key=" + tok + "#" + tok,
		"HTTPS://Feeds.Example/liste.txt?token=" + tok,
		"https://feeds.example?token=" + tok,
		"https://user:" + tok + "@feeds.example/x",
		"https://feeds.example/%zz" + tok,
		"nur-text-" + tok,
	} {
		if got := SafeHost(u); strings.Contains(got, tok) {
			t.Errorf("SafeHost(%q) = %q", u, got)
		}
	}
	if got := SafeHost("HTTPS://Feeds.Example:8443/x?t=1"); got != "feeds.example:8443" {
		t.Errorf("Host: %q", got)
	}
	// Transportfehler: nicht erreichbarer Port, Token in Pfad und Query.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	c := NewClient(nil)
	for _, u := range []string{"http://" + addr + "/" + tok + "?k=" + tok, "http://" + addr + "/%zz" + tok, "http://[::1" + tok} {
		_, _, err := c.do(context.Background(), http.MethodGet, u, nil, nil)
		if err == nil || strings.Contains(err.Error(), tok) {
			t.Errorf("%s: %v", u, err)
		}
	}
	// Laden einer Liste, die nicht erreichbar ist
	src, _, err := LoadLocalList(context.Background(), c, ListConfig{ID: "x", URL: "http://" + addr + "/" + tok + "/a.txt?k=" + tok})
	if err == nil || src != nil || strings.Contains(err.Error(), tok) {
		t.Errorf("Laden: %v", err)
	}
}
