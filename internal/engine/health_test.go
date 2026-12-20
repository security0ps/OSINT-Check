package engine

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"osint-check/internal/sources"
)

func healthOfSource(e *Engine, id string) Health {
	for _, c := range e.Sources() {
		if c.Source.ID == id {
			return e.SourceHealth(c)
		}
	}
	return Health{}
}

func TestHealthFromRealAnswersOnly(t *testing.T) {
	var calls atomic.Int32
	var fail atomic.Bool
	e := testEngine(&calls, func() (sources.Finding, error) {
		if fail.Load() {
			return sources.Finding{}, sources.ErrUnauthorized
		}
		return sources.Finding{Verdict: sources.Clean}, nil
	}, sources.Limit{})
	if h := healthOfSource(e, "s"); h.Status != HealthNotTested || h.LastRequest != nil {
		t.Fatalf("vor der ersten Anfrage: %+v", h)
	}
	wait(t, must(e.Submit("8.8.8.8", false)))
	h := healthOfSource(e, "s")
	if h.Status != HealthOK || h.LastRequest == nil || h.LastSuccess == nil || h.Diagnosis != "" {
		t.Fatalf("nach Erfolg: %+v", h)
	}
	first := *h.LastRequest
	time.Sleep(5 * time.Millisecond)
	// Ein Treffer aus dem Zwischenspeicher ist keine Antwort des Dienstes.
	wait(t, must(e.Submit("8.8.8.8", false)))
	if h := healthOfSource(e, "s"); !h.LastRequest.Equal(first) {
		t.Fatalf("Zwischenspeicher zählt als Anfrage: %+v", h)
	}
	fail.Store(true)
	wait(t, must(e.Submit("8.8.4.4", false)))
	h = healthOfSource(e, "s")
	if h.Status != HealthAuthFailed || h.Diagnosis != sources.ClassInvalidKey || h.LastSuccess == nil || !h.LastSuccess.Equal(first) {
		t.Fatalf("nach Fehler: %+v", h)
	}
}

func TestHealthStaleAndKeyChange(t *testing.T) {
	var calls atomic.Int32
	e := testEngine(&calls, func() (sources.Finding, error) { return sources.Finding{}, sources.ErrRateLimited }, sources.Limit{})
	wait(t, must(e.Submit("8.8.8.8", false)))
	if h := healthOfSource(e, "s"); h.Status != HealthRateLimited {
		t.Fatalf("%+v", h)
	}
	e.hmu.Lock()
	f := e.health["s"]
	f.Attempt = time.Now().Add(-StaleAfter - time.Minute)
	e.health["s"] = f
	e.hmu.Unlock()
	if h := healthOfSource(e, "s"); h.Status != HealthStale || h.LastStatus != HealthRateLimited {
		t.Fatalf("veraltet: %+v", h)
	}
	e.SetKey("s", "neu")
	if h := healthOfSource(e, "s"); h.Status != HealthNotTested {
		t.Fatalf("nach Key-Wechsel: %+v", h)
	}
	e.SetKey("s", "")
	if h := healthOfSource(e, "s"); h.Status != HealthNotConfigured || h.Testable {
		t.Fatalf("ohne Key: %+v", h)
	}
}

// Ein Ergebnis zum alten Key darf den Status des neuen nicht setzen.
func TestHealthIgnoresAnswersForOldKey(t *testing.T) {
	var calls atomic.Int32
	e := testEngine(&calls, func() (sources.Finding, error) { return sources.Finding{}, nil }, sources.Limit{})
	e.record("s", "alt", sources.ErrUnauthorized)
	if h := healthOfSource(e, "s"); h.Status != HealthNotTested {
		t.Fatalf("%+v", h)
	}
}

func TestSourceTestRules(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	e := testEngine(&calls, func() (sources.Finding, error) { return sources.Finding{}, nil }, sources.Limit{PerDay: 2})
	src := e.Sources()[0].Source
	if err := e.TestSource(context.Background(), "s"); !errors.Is(err, ErrNoTest) {
		t.Fatalf("ohne Test: %v", err)
	}
	if err := e.TestSource(context.Background(), "gibtsnicht"); !errors.Is(err, ErrUnknownSource) {
		t.Fatalf("unbekannt: %v", err)
	}
	src.Test = func(ctx context.Context, _ *sources.Client, key string) error {
		calls.Add(1)
		if key != "k" {
			t.Errorf("Key %q", key)
		}
		<-release
		return sources.ErrUnauthorized
	}
	done := make(chan error)
	go func() { done <- e.TestSource(context.Background(), "s") }()
	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if err := e.TestSource(context.Background(), "s"); !errors.Is(err, ErrTestRunning) {
		t.Fatalf("zweiter Test parallel: %v", err)
	}
	close(release)
	if err := <-done; !errors.Is(err, sources.ErrUnauthorized) {
		t.Fatalf("Ergebnis: %v", err)
	}
	if h := healthOfSource(e, "s"); h.Status != HealthAuthFailed || !h.Testable {
		t.Fatalf("Status nach Test: %+v", h)
	}
	// Mindestabstand zwischen zwei Tests.
	if err := e.TestSource(context.Background(), "s"); !errors.Is(err, ErrTestTooSoon) || calls.Load() != 1 {
		t.Fatalf("zu schnell: %v", err)
	}
	clearGap := func() { e.hmu.Lock(); clear(e.lastTest); e.hmu.Unlock() }
	clearGap()
	// Das Tageslimit gilt auch für Tests: zweiter Test geht, dritter nicht.
	if err := e.TestSource(context.Background(), "s"); !errors.Is(err, sources.ErrUnauthorized) {
		t.Fatalf("zweiter Test: %v", err)
	}
	clearGap()
	if err := e.TestSource(context.Background(), "s"); !errors.Is(err, ErrDailyLimit) || calls.Load() != 2 {
		t.Fatalf("Tageslimit: %v, %d Anfragen", err, calls.Load())
	}
	e.SetKey("s", "")
	if err := e.TestSource(context.Background(), "s"); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("ohne Key: %v", err)
	}
}

// Listen und RDAP führen ihren Status selbst; die Engine schreibt nichts.
func TestHealthOwnFetches(t *testing.T) {
	var calls atomic.Int32
	e := testEngine(&calls, func() (sources.Finding, error) { return sources.Finding{}, errors.New("x") }, sources.Limit{})
	src := e.Sources()[0].Source
	at := time.Now().Add(-time.Minute)
	src.Download = func() sources.Fetch { return sources.Fetch{Attempt: at, Success: at} }
	wait(t, must(e.Submit("8.8.8.8", false)))
	if h := healthOfSource(e, "s"); h.Status != HealthOK || !h.LastRequest.Equal(at) {
		t.Fatalf("%+v", h)
	}
	e.hmu.Lock()
	n := len(e.health)
	e.hmu.Unlock()
	if n != 0 {
		t.Fatal("Engine hat Listenstatus geschrieben")
	}
	src.Download = nil
	src.Registries = func() []sources.Fetch {
		return []sources.Fetch{
			{Name: "rdap.alt.example", Attempt: at, Class: sources.ClassDNS},
			{Name: "rdap.neu.example", Attempt: at.Add(time.Second), Success: at.Add(time.Second)},
		}
	}
	h := healthOfSource(e, "s")
	if h.Status != HealthOK || len(h.Registries) != 2 || h.Registries[0].Status != HealthDNS {
		t.Fatalf("%+v", h)
	}
}
