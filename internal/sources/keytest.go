package sources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Ein Key gilt nur als geprüft, wenn der Dienst eine Anfrage, die einen
// gültigen Key verlangt, mit HTTP 200 und den erwarteten Daten beantwortet.

// ErrKeyUnverified bedeutet: Der Dienst hat weder angenommen noch abgelehnt.
var ErrKeyUnverified = errors.New("Key konnte nicht geprüft werden")

func verifyStatus(code int, err error) error {
	if err != nil {
		return fmt.Errorf("%w: %w", ErrKeyUnverified, err)
	}
	if code == http.StatusOK {
		return nil
	}
	if e := httpError(code); errors.Is(e, ErrUnauthorized) {
		return e // 401 und 403 bleiben für die Diagnose unterscheidbar
	} else if e != nil {
		return fmt.Errorf("%w: %w", ErrKeyUnverified, e)
	}
	return ErrKeyUnverified
}

func verifyVT(ctx context.Context, c *Client, key string) error {
	code, data, err := c.do(ctx, http.MethodGet, c.base("https://www.virustotal.com/api/v3")+"/domains/example.com", map[string]string{"x-apikey": key}, nil)
	if err := verifyStatus(code, err); err != nil {
		return err
	}
	var r struct {
		Data struct {
			Type string
			ID   string
		}
	}
	if decode(data, &r) != nil || r.Data.Type != "domain" || r.Data.ID != "example.com" {
		return ErrKeyUnverified
	}
	return nil
}

func verifyAbuseIPDB(ctx context.Context, c *Client, key string) error {
	q := url.Values{"ipAddress": {"8.8.8.8"}, "maxAgeInDays": {"1"}}
	code, data, err := c.do(ctx, http.MethodGet, c.base("https://api.abuseipdb.com/api/v2")+"/check?"+q.Encode(), map[string]string{"Key": key}, nil)
	if err := verifyStatus(code, err); err != nil {
		return err
	}
	var r struct {
		Data struct {
			IPAddress string
		}
	}
	if decode(data, &r) != nil || r.Data.IPAddress != "8.8.8.8" {
		return ErrKeyUnverified
	}
	return nil
}

func verifyURLscan(ctx context.Context, c *Client, key string) error {
	code, data, err := c.do(ctx, http.MethodGet, c.base("https://urlscan.io/api/v1")+"/quotas", map[string]string{"API-Key": key}, nil)
	if err := verifyStatus(code, err); err != nil {
		return err
	}
	var r struct {
		Limits map[string]json.RawMessage
	}
	if decode(data, &r) != nil || len(r.Limits) == 0 {
		return ErrKeyUnverified
	}
	return nil
}

func verifyOTX(ctx context.Context, c *Client, key string) error {
	code, data, err := c.do(ctx, http.MethodGet, c.base("https://otx.alienvault.com/api/v1")+"/pulses/subscribed?limit=1", map[string]string{"X-OTX-API-KEY": key}, nil)
	if err := verifyStatus(code, err); err != nil {
		return err
	}
	var r struct {
		Results []json.RawMessage
	}
	if decode(data, &r) != nil || r.Results == nil {
		return ErrKeyUnverified
	}
	return nil
}

// abuse.ch: Eine Host-Abfrage bei URLhaus verlangt den Auth-Key. Nur eine
// reguläre Antwort (Treffer oder kein Treffer) bestätigt den Key.
func verifyAbuseCh(ctx context.Context, c *Client, key string) error {
	form := url.Values{"host": {"example.com"}}
	code, data, err := c.do(ctx, http.MethodPost, c.base("https://urlhaus-api.abuse.ch/v1")+"/host/", formHeaders(key), strings.NewReader(form.Encode()))
	if err := verifyStatus(code, err); err != nil {
		return err
	}
	var r struct {
		Status string `json:"query_status"`
	}
	if decode(data, &r) != nil {
		return ErrKeyUnverified
	}
	switch {
	case r.Status == "ok" || r.Status == "no_results":
		return nil
	case strings.Contains(r.Status, "auth"):
		return ErrUnauthorized
	}
	return ErrKeyUnverified
}

// Verbindungstests mit festen Testwerten. Ein regulärer Treffer oder ein
// reguläres „nicht gefunden“ bestätigen Erreichbarkeit und Key.

// SHA-256 einer leeren Datei.
const testHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func abuseStatus(name, status string, ok ...string) error {
	for _, s := range ok {
		if status == s {
			return nil
		}
	}
	if status == "" {
		return errIncomplete
	}
	return statusError(name, status)
}

func testBazaar(ctx context.Context, c *Client, key string) error {
	form := url.Values{"query": {"get_info"}, "hash": {testHash}}
	code, data, err := c.do(ctx, http.MethodPost, c.base("https://mb-api.abuse.ch/api/v1")+"/", formHeaders(key), strings.NewReader(form.Encode()))
	if err == nil {
		err = httpError(code)
	}
	if err != nil {
		return err
	}
	var r struct {
		Status string `json:"query_status"`
	}
	if err := decode(data, &r); err != nil {
		return err
	}
	return abuseStatus("MalwareBazaar", r.Status, "ok", "hash_not_found", "no_results")
}

func testThreatFox(ctx context.Context, c *Client, key string) error {
	h := abuseKey(key)
	h["Content-Type"] = "application/json"
	body := `{"query":"search_ioc","search_term":"example.com","exact_match":true}`
	code, data, err := c.do(ctx, http.MethodPost, c.base("https://threatfox-api.abuse.ch/api/v1")+"/", h, strings.NewReader(body))
	if err == nil {
		err = httpError(code)
	}
	if err != nil {
		return err
	}
	var r struct {
		Status string `json:"query_status"`
	}
	if err := decode(data, &r); err != nil {
		return err
	}
	return abuseStatus("ThreatFox", r.Status, "ok", "no_result", "no_results")
}

// testCIRCL fragt die Statistik des Dienstes ab, ohne einen Hash zu senden.
func testCIRCL(ctx context.Context, c *Client, _ string) error {
	code, data, err := c.do(ctx, http.MethodGet, c.base("https://hashlookup.circl.lu")+"/info", nil, nil)
	if err == nil {
		err = httpError(code)
	}
	if err != nil {
		return err
	}
	var r map[string]json.RawMessage
	if err := decode(data, &r); err != nil {
		return err
	}
	if len(r) == 0 {
		return errIncomplete
	}
	return nil
}
