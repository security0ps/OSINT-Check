package engine

import (
	"context"
	"errors"
	"time"

	"osint-check/internal/sources"
)

// Der Quellenstatus entsteht nur aus echten Antworten der Dienste: aus
// Prüfungen, die nicht aus dem Zwischenspeicher kamen, und aus manuellen
// Verbindungstests. Er liegt nur im Arbeitsspeicher, gilt nach 30 Minuten als
// veraltet und beginnt nach einem Neustart oder einer Key-Änderung neu.
const StaleAfter = 30 * time.Minute

// testGap ist der Mindestabstand zwischen zwei Tests derselben Quelle. Er
// bremst auch Quellen ohne eigenes Limit, etwa eigene Listen.
const testGap = 10 * time.Second

// Statuswerte einer Quelle.
const (
	HealthOK            = "operational"
	HealthRateLimited   = "rate_limited"
	HealthAuthFailed    = "auth_failed"
	HealthConnection    = "connection_failed"
	HealthTLS           = "tls_error"
	HealthDNS           = "dns_failed"
	HealthTimeout       = "timeout"
	HealthServiceError  = "service_error"
	HealthInvalid       = "invalid_response"
	HealthNotConfigured = "not_configured"
	HealthNotTested     = "not_tested"
	HealthStale         = "stale"
	HealthDisabled      = "disabled"
)

// Fehler des manuellen Verbindungstests.
var (
	ErrUnknownSource = errors.New("Quelle nicht gefunden")
	ErrNoTest        = errors.New("Für diese Quelle gibt es keinen Verbindungstest")
	ErrNotConfigured = errors.New("Ohne API-Key ist kein Verbindungstest möglich")
	ErrTestRunning   = errors.New("Für diese Quelle läuft bereits ein Verbindungstest")
	ErrTestTooSoon   = errors.New("Bitte einige Sekunden warten, bevor du diese Quelle erneut testest")
)

// Health ist der Status einer Quelle für die Oberfläche. Er enthält nur
// Schlüssel und Zeiten, nie Fehlertexte, Adressen oder Zugangsdaten.
type Health struct {
	Status      string           `json:"status"`
	Diagnosis   string           `json:"diagnosis,omitempty"`
	LastStatus  string           `json:"last_status,omitempty"` // bei stale
	LastRequest *time.Time       `json:"last_request,omitempty"`
	LastSuccess *time.Time       `json:"last_success,omitempty"`
	Testable    bool             `json:"testable"`
	Registries  []RegistryHealth `json:"registries,omitempty"`
}

// RegistryHealth ist der Status eines einzelnen RDAP-Servers.
type RegistryHealth struct {
	Name string `json:"name"`
	Health
}

func statusOf(class string) string {
	switch class {
	case "":
		return HealthOK
	case sources.ClassInvalidKey, sources.ClassPermission:
		return HealthAuthFailed
	case sources.ClassRateLimit:
		return HealthRateLimited
	case sources.ClassTLS:
		return HealthTLS
	case sources.ClassDNS:
		return HealthDNS
	case sources.ClassTimeout:
		return HealthTimeout
	case sources.ClassProxy, sources.ClassUnreachable:
		return HealthConnection
	case sources.ClassServiceError:
		return HealthServiceError
	}
	return HealthInvalid
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	t = t.UTC()
	return &t
}

func healthOf(f sources.Fetch, now time.Time) Health {
	if f.Attempt.IsZero() {
		return Health{Status: HealthNotTested}
	}
	h := Health{Status: statusOf(f.Class), Diagnosis: f.Class, LastRequest: timePtr(f.Attempt), LastSuccess: timePtr(f.Success)}
	if now.Sub(f.Attempt) > StaleAfter {
		h.LastStatus, h.Status = h.Status, HealthStale
	}
	return h
}

// ownFetches meldet, ob die Quelle ihren Status selbst führt (Listen, RDAP).
func ownFetches(s *sources.Source) bool { return s.Download != nil || s.Registries != nil }

// record merkt sich das Ergebnis einer echten Anfrage. Gehört es zu einem
// inzwischen geänderten Key, wird es verworfen.
func (e *Engine) record(id, key string, err error) {
	e.mu.Lock()
	current := ""
	found := false
	for _, s := range e.sources {
		if s.Source.ID == id {
			current, found = s.Key, true
		}
	}
	e.mu.Unlock()
	if !found || current != key {
		return
	}
	now := time.Now()
	e.hmu.Lock()
	defer e.hmu.Unlock()
	f := e.health[id]
	f.Attempt, f.Class = now, ""
	if err != nil {
		f.Class = sources.ErrorClass(err)
	} else {
		f.Success = now
	}
	e.health[id] = f
}

func (e *Engine) resetHealth(id string) {
	e.hmu.Lock()
	defer e.hmu.Unlock()
	delete(e.health, id)
}

// SourceHealth liefert den Status einer Quelle.
func (e *Engine) SourceHealth(cfg SourceConfig) Health {
	src := cfg.Source
	now := time.Now()
	configured := src.KeyName == "" || cfg.Key != ""
	if !configured {
		return Health{Status: HealthNotConfigured}
	}
	var h Health
	switch {
	case src.Download != nil:
		h = healthOf(src.Download(), now)
	case src.Registries != nil:
		// Gesamtstatus ist der jüngste Abruf, darunter jeder Server einzeln.
		var latest sources.Fetch
		var regs []RegistryHealth
		for _, f := range src.Registries() {
			if f.Attempt.After(latest.Attempt) {
				latest = f
			}
			regs = append(regs, RegistryHealth{Name: f.Name, Health: healthOf(f, now)})
		}
		h = healthOf(latest, now)
		h.Registries = regs
	default:
		e.hmu.Lock()
		f := e.health[src.ID]
		e.hmu.Unlock()
		h = healthOf(f, now)
	}
	h.Testable = src.Test != nil || src.Verify != nil
	return h
}

// TestSource prüft die Verbindung einer Quelle mit einem festen Testwert.
// Der Test läuft über das Limit der Quelle, nie parallel zu einem anderen
// Test derselben Quelle und ohne Wiederholung.
func (e *Engine) TestSource(ctx context.Context, id string) error {
	var cfg SourceConfig
	found := false
	for _, c := range e.Sources() {
		if c.Source.ID == id {
			cfg, found = c, true
		}
	}
	if !found {
		return ErrUnknownSource
	}
	test := cfg.Source.Test
	if test == nil {
		test = cfg.Source.Verify
	}
	if test == nil {
		return ErrNoTest
	}
	if cfg.Source.KeyName != "" && cfg.Key == "" {
		return ErrNotConfigured
	}
	e.hmu.Lock()
	if e.testing[id] {
		e.hmu.Unlock()
		return ErrTestRunning
	}
	if last, ok := e.lastTest[id]; ok && time.Since(last) < testGap {
		e.hmu.Unlock()
		return ErrTestTooSoon
	}
	e.testing[id] = true
	e.lastTest[id] = time.Now()
	e.hmu.Unlock()
	defer func() {
		e.hmu.Lock()
		delete(e.testing, id)
		e.hmu.Unlock()
	}()
	if err := cfg.Limiter.Wait(ctx); err != nil {
		return err // Tageslimit oder Abbruch: keine Anfrage gesendet
	}
	err := test(ctx, e.client, cfg.Key)
	if ctx.Err() == nil && !ownFetches(cfg.Source) {
		e.record(id, cfg.Key, err)
	}
	if ctx.Err() != nil && err != nil {
		return ctx.Err()
	}
	return err
}
