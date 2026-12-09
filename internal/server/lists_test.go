package server

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"osint-check/internal/sources"
)

// listTransport liefert Textdateien je nach Pfad, andere Pfade ergeben 404.
type listTransport map[string]string

func (l listTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	body, ok := l[r.URL.Path]
	code := 200
	if !ok {
		code = 404
	}
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func listSource(s *Server, id string) *sources.ListStatus {
	for _, c := range s.eng.Sources() {
		if c.Source.ID == sources.ListIDPrefix+id && c.Source.ListStatus != nil {
			st := c.Source.ListStatus()
			return &st
		}
	}
	return nil
}

func TestWebListLifecycle(t *testing.T) {
	rt := listTransport{
		"/blockliste/Hashwerte.txt": "44d88612fea8a8f36de82e1278abb02f\n275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f\n",
		"/blockliste/IPs.txt":       "198.51.100.7\n203.0.113.0/24\n",
		"/blockliste/Leer.txt":      "nur Text\n",
	}
	s, c, dir := keyServer(t, rt, map[string]string{})

	w := authenticatedRequest(s, "PUT", "/api/lists", local, `{"name":"MISP Hashwerte","url":"http://187.187.187.187/blockliste/Hashwerte.txt","group":"MISP"}`, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"id":"misp-hashwerte"`) || !strings.Contains(w.Body.String(), `"entries":2`) {
		t.Fatalf("anlegen: %d %s", w.Code, w.Body.String())
	}
	if st := listSource(s, "misp-hashwerte"); st == nil || st.Entries != 2 || st.Group != "misp" {
		t.Fatalf("Quelle nicht aktiv: %+v", st)
	}

	// Gleicher Name ergibt eine neue ID, keine Überschreibung.
	if w := authenticatedRequest(s, "PUT", "/api/lists", local, `{"name":"MISP Hashwerte","url":"http://187.187.187.187/blockliste/IPs.txt","group":"misp"}`, nil); !strings.Contains(w.Body.String(), `"id":"misp-hashwerte-2"`) {
		t.Fatalf("zweite Liste: %s", w.Body.String())
	}

	// Falsche Adresse oder Datei ohne Werte: nichts wird gespeichert, alter Stand bleibt.
	for _, url := range []string{"http://187.187.187.187/blockliste/Fehlt.txt", "http://187.187.187.187/blockliste/Leer.txt", "ftp://x/y.txt"} {
		w := authenticatedRequest(s, "PUT", "/api/lists", local, `{"id":"misp-hashwerte","name":"MISP Hashwerte","url":"`+url+`"}`, nil)
		if w.Code == 200 {
			t.Fatalf("%s wurde gespeichert", url)
		}
		if st := listSource(s, "misp-hashwerte"); st == nil || !strings.HasSuffix(st.URL, "Hashwerte.txt") {
			t.Fatalf("%s hat die aktive Liste verändert: %+v", url, st)
		}
	}

	// Adresse ändern.
	if w := authenticatedRequest(s, "PUT", "/api/lists", local, `{"id":"misp-hashwerte","name":"MISP Hashwerte","url":"http://10.0.0.20/blockliste/Hashwerte.txt","group":"misp","refresh_minutes":30}`, nil); w.Code != 200 {
		t.Fatalf("ändern: %d %s", w.Code, w.Body.String())
	}
	if st := listSource(s, "misp-hashwerte"); st == nil || st.URL != "http://10.0.0.20/blockliste/Hashwerte.txt" || st.Refresh != 30 {
		t.Fatalf("Änderung nicht aktiv: %+v", st)
	}

	// Meta zeigt die Listen als änderbar.
	meta := authenticatedRequest(s, "GET", "/api/meta", local, "", nil).Body.String()
	if !strings.Contains(meta, `"web_list":true`) || !strings.Contains(meta, `"entries":2`) {
		t.Fatalf("meta: %s", meta)
	}

	// Gespeichert und nach einem Neustart wieder da.
	var stored []sources.ListConfig
	data, _ := os.ReadFile(filepath.Join(dir, "lists.json"))
	if err := json.Unmarshal(data, &stored); err != nil || len(stored) != 2 {
		t.Fatalf("lists.json: %s", data)
	}
	if again, err := OpenCredentials(dir, "x"); err != nil || len(again.WebLists()) != 2 {
		t.Fatalf("nach Neustart: %v", err)
	}

	// Entfernen.
	if w := authenticatedRequest(s, "DELETE", "/api/lists/misp-hashwerte-2", local, "", nil); w.Code != 200 || listSource(s, "misp-hashwerte-2") != nil || len(c.WebLists()) != 1 {
		t.Fatalf("entfernen: %d %s", w.Code, w.Body.String())
	}
	// Unbekannte oder eingebaute Quellen lassen sich nicht entfernen oder ändern.
	if w := authenticatedRequest(s, "DELETE", "/api/lists/virustotal", local, "", nil); w.Code != 400 {
		t.Fatalf("eingebaute Quelle: %d", w.Code)
	}
	if w := authenticatedRequest(s, "PUT", "/api/lists", local, `{"id":"aus-config","name":"X","url":"http://10.0.0.20/blockliste/IPs.txt"}`, nil); w.Code != 400 || !strings.Contains(w.Body.String(), "list_managed") {
		t.Fatalf("fremde ID: %d %s", w.Code, w.Body.String())
	}
}

func TestWebListNeedsLogin(t *testing.T) {
	s, _, _ := keyServer(t, listTransport{}, map[string]string{})
	w := req(s, "PUT", "/api/lists", local, `{"name":"X","url":"http://10.0.0.20/a.txt"}`, nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("ohne Anmeldung: %d", w.Code)
	}
}

func TestSlug(t *testing.T) {
	for in, want := range map[string]string{"MISP Hashwerte": "misp-hashwerte", "  Größe & Ü!  ": "groesse-ue", "***": ""} {
		if got := slug(in); got != want {
			t.Errorf("slug(%q) = %q, erwartet %q", in, got, want)
		}
	}
}

func TestWebListLogHidesURLSecrets(t *testing.T) {
	const tok = "GEHEIMTOKEN123"
	rt := listTransport{"/" + tok + "/Hashwerte.txt": "44d88612fea8a8f36de82e1278abb02f\n"}
	s, _, _ := keyServer(t, rt, map[string]string{})
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	for _, u := range []string{
		"http://feeds.example/" + tok + "/Hashwerte.txt?key=" + tok, // Erfolg
		"http://feeds.example/" + tok + "/Fehlt.txt?key=" + tok,     // 404
		"HTTP://feeds.example/%zz" + tok,                            // nicht lesbar
	} {
		w := authenticatedRequest(s, "PUT", "/api/lists", local, `{"name":"Feed","url":"`+u+`"}`, nil)
		if strings.Contains(w.Body.String(), tok) {
			t.Errorf("%s: Antwort enthält den Token: %s", u, w.Body.String())
		}
	}
	if !strings.Contains(logs.String(), "gespeichert") {
		t.Fatalf("Erfolg nicht geloggt: %s", logs.String())
	}
	if strings.Contains(logs.String(), tok) {
		t.Fatalf("Log enthält den Token: %s", logs.String())
	}
}
