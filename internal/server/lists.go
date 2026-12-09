package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"osint-check/internal/engine"
	"osint-check/internal/sources"
)

const maxWebLists = 50

// handleListPut legt eine eigene Liste an oder ändert sie. Gespeichert wird nur,
// wenn die Liste geladen werden kann und erkennbare Werte enthält. Sonst bleibt
// der bisherige Stand aktiv.
func (s *Server) handleListPut(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID             string `json:"id"`
		Name           string `json:"name"`
		URL            string `json:"url"`
		Group          string `json:"group"`
		Verdict        string `json:"verdict"`
		RefreshMinutes int    `json:"refresh_minutes"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	c := s.opt.Credentials
	if c == nil {
		writeError(w, 403, "settings_managed", "Listenverwaltung deaktiviert")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	body.URL = strings.TrimSpace(body.URL)
	body.Group = slug(body.Group)
	if body.Name == "" || len([]rune(body.Name)) > 60 || strings.IndexFunc(body.Name, unicode.IsControl) >= 0 ||
		body.URL == "" || len(body.URL) > 2048 || strings.ContainsAny(body.URL, " \r\n\t") {
		writeError(w, 400, "list_invalid", "Name (höchstens 60 Zeichen) und Adresse angeben")
		return
	}
	ip := s.clientIP(r)
	c.listOp.Lock()
	defer c.listOp.Unlock()
	lists := c.WebLists()
	idx := -1
	lc := sources.ListConfig{ID: body.ID, Name: body.Name, URL: body.URL, Group: body.Group, Verdict: body.Verdict, RefreshMinutes: body.RefreshMinutes}
	if body.ID == "" {
		if len(lists) >= maxWebLists {
			writeError(w, 400, "list_limit", "Höchstens "+strconv.Itoa(maxWebLists)+" eigene Listen")
			return
		}
		lc.ID = s.freeListID(body.Name)
	} else {
		for i, l := range lists {
			if l.ID == body.ID {
				idx = i
				lc.AuthEnv = l.AuthEnv
			}
		}
		if idx < 0 {
			writeError(w, 400, "list_managed", "Diese Liste steht in der config.json und kann nur dort geändert werden")
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	src, entries, err := sources.LoadLocalList(ctx, s.eng.Client(), lc)
	cancel()
	if err != nil {
		log.Printf("Lokale Liste %s nicht gespeichert (%v): %s", lc.ID, err, ip)
		writeError(w, http.StatusBadGateway, "list_unloadable", err.Error()+". Die Liste wurde nicht gespeichert")
		return
	}
	if idx < 0 {
		lists = append(lists, lc)
	} else {
		lists[idx] = lc
	}
	data, _ := json.Marshal(lists)
	c.mu.Lock()
	err = c.write("lists.json", data)
	if err == nil {
		c.lists = lists
	}
	c.mu.Unlock()
	if err != nil {
		writeError(w, 500, "save_failed", "Einstellungen konnten nicht gespeichert werden")
		return
	}
	s.eng.PutSource(&engine.SourceConfig{Source: src, Limiter: engine.NewLimiter(src.Limit)})
	log.Printf("Lokale Liste %s (%s) in der Weboberfläche gespeichert, %d Einträge: %s", lc.ID, sources.SafeHost(lc.URL), entries, ip)
	writeJSON(w, 200, map[string]any{"ok": true, "id": lc.ID, "entries": entries})
}

// handleListDelete entfernt eine in der Weboberfläche angelegte Liste.
func (s *Server) handleListDelete(w http.ResponseWriter, r *http.Request) {
	c := s.opt.Credentials
	if c == nil {
		writeError(w, 403, "settings_managed", "Listenverwaltung deaktiviert")
		return
	}
	id := r.PathValue("id")
	c.listOp.Lock()
	defer c.listOp.Unlock()
	lists := c.WebLists()
	kept := lists[:0]
	for _, l := range lists {
		if l.ID != id {
			kept = append(kept, l)
		}
	}
	if len(kept) == len(lists) {
		writeError(w, 400, "list_managed", "Diese Liste steht in der config.json und kann nur dort geändert werden")
		return
	}
	data, _ := json.Marshal(kept)
	c.mu.Lock()
	err := c.write("lists.json", data)
	if err == nil {
		c.lists = kept
	}
	c.mu.Unlock()
	if err != nil {
		writeError(w, 500, "save_failed", "Einstellungen konnten nicht gespeichert werden")
		return
	}
	s.eng.RemoveSource(sources.ListIDPrefix + id)
	log.Printf("Lokale Liste %s in der Weboberfläche entfernt: %s", id, s.clientIP(r))
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// freeListID bildet aus dem Namen eine freie ID, z. B. "MISP Hashwerte" →
// "misp-hashwerte", bei Bedarf mit Zähler.
func (s *Server) freeListID(name string) string {
	base := slug(name)
	if base == "" {
		base = "liste"
	}
	if len(base) > 36 {
		base = strings.TrimRight(base[:36], "-")
	}
	taken := map[string]bool{}
	for _, src := range s.eng.Sources() {
		taken[src.Source.ID] = true
	}
	id := base
	for n := 2; taken[sources.ListIDPrefix+id]; n++ {
		id = base + "-" + strconv.Itoa(n)
	}
	return id
}

func slug(v string) string {
	v = strings.NewReplacer("ä", "ae", "ö", "oe", "ü", "ue", "ß", "ss", "Ä", "ae", "Ö", "oe", "Ü", "ue").Replace(strings.TrimSpace(v))
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(v) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	out := strings.TrimRight(b.String(), "-")
	if len(out) > 40 {
		out = strings.TrimRight(out[:40], "-")
	}
	return out
}
