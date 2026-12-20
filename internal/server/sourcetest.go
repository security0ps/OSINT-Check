package server

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"osint-check/internal/engine"
	"osint-check/internal/sources"
)

// handleSourceTest prüft auf ausdrücklichen Wunsch die Verbindung einer Quelle
// mit einem festen Testwert. Der Test zählt gegen die Limits der Quelle, läuft
// nie doppelt und wird nicht wiederholt. Die Antwort enthält nur Statusschlüssel,
// nie Fehlertexte des Systems, Proxy-Adressen oder Keys.
func (s *Server) handleSourceTest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	err := s.eng.TestSource(ctx, id)
	cancel()
	switch {
	case errors.Is(err, engine.ErrUnknownSource):
		writeError(w, http.StatusNotFound, "source_missing", err.Error())
		return
	case errors.Is(err, engine.ErrNoTest):
		writeError(w, http.StatusBadRequest, "test_unavailable", err.Error())
		return
	case errors.Is(err, engine.ErrNotConfigured):
		writeError(w, http.StatusBadRequest, "test_not_configured", err.Error())
		return
	case errors.Is(err, engine.ErrTestRunning):
		writeError(w, http.StatusConflict, "test_running", err.Error())
		return
	case errors.Is(err, engine.ErrTestTooSoon):
		writeError(w, http.StatusTooManyRequests, "test_too_soon", err.Error())
		return
	case errors.Is(err, engine.ErrDailyLimit):
		writeError(w, http.StatusTooManyRequests, "test_daily_limit", "Tageslimit der Quelle erreicht, der Test wurde nicht ausgeführt")
		return
	case r.Context().Err() != nil:
		return // Anfrage vom Browser abgebrochen
	case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		writeError(w, http.StatusGatewayTimeout, "test_timeout", "Der Test wurde nach 30 Sekunden abgebrochen")
		return
	}
	class := ""
	if err != nil {
		class = sources.ErrorClass(err)
	}
	result := "ok"
	if class != "" {
		result = class
	}
	log.Printf("Verbindungstest für %s: %s (%s)", id, result, s.clientIP(r))
	var health engine.Health
	for _, c := range s.eng.Sources() {
		if c.Source.ID == id {
			health = s.eng.SourceHealth(c)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": err == nil, "diagnosis": class, "health": health})
}
