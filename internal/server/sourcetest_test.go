package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSourceTestEndpoint(t *testing.T) {
	s, _, _ := keyServer(t, statusTransport{403}, map[string]string{"otx": "GEHEIMER-KEY"})

	// Ohne Anmeldung kein Test.
	r := httptest.NewRequest("POST", "/api/sources/otx/test", strings.NewReader(""))
	r.Host = local
	r.RemoteAddr = "127.0.0.1:1"
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("ohne Anmeldung: %d", w.Code)
	}

	for path, code := range map[string]int{
		"/api/sources/gibtsnicht/test": 404,
		"/api/sources/virustotal/test": 400, // kein Key
	} {
		if w := authenticatedRequest(s, "POST", path, local, ``, nil); w.Code != code {
			t.Errorf("%s: %d %s", path, w.Code, w.Body.String())
		}
	}

	w = authenticatedRequest(s, "POST", "/api/sources/otx/test", local, ``, nil)
	var out struct {
		OK        bool   `json:"ok"`
		Diagnosis string `json:"diagnosis"`
		Health    struct {
			Status string `json:"status"`
		} `json:"health"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if out.OK || out.Diagnosis != "missing_permission" || out.Health.Status != "auth_failed" {
		t.Fatalf("%s", w.Body.String())
	}
	meta := authenticatedRequest(s, "GET", "/api/meta", local, ``, nil).Body.String()
	for _, body := range []string{w.Body.String(), meta} {
		if strings.Contains(body, "GEHEIMER-KEY") {
			t.Fatal("Key in der Antwort")
		}
	}
	if !strings.Contains(meta, `"id":"otx"`) || !strings.Contains(meta, `"status":"auth_failed"`) || !strings.Contains(meta, `"disabled_sources":[]`) || !strings.Contains(meta, `"status":"not_configured"`) {
		t.Fatalf("Meta ohne Status: %s", meta)
	}
}

// Seiten fremder Herkunft dürfen keinen Test auslösen.
func TestSourceTestRejectsCrossSite(t *testing.T) {
	s, _, _ := keyServer(t, statusTransport{200}, map[string]string{"otx": "k"})
	w := authenticatedRequest(s, "POST", "/api/sources/otx/test", local, ``, func(r *http.Request) {
		r.Header.Set("Origin", "https://fremd.example")
		r.Header.Set("Sec-Fetch-Site", "cross-site")
	})
	if w.Code != 403 {
		t.Fatalf("%d", w.Code)
	}
}
