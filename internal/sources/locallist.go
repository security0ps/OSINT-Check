package sources

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"osint-check/internal/ioc"
)

// ListConfig beschreibt eine lokale Blockliste (z. B. einen MISP-Export), die
// per HTTP oder HTTPS als Textdatei abgerufen wird.
type ListConfig struct {
	// ID erscheint in Logs und in disabled_sources als "liste-<id>".
	ID   string `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url"`
	// Group fasst Listen derselben Herkunft zu einer Stimme zusammen.
	// Mehrere Exporte aus einer MISP-Instanz sollten dieselbe Gruppe haben.
	Group string `json:"group"`
	// Verdict für Treffer: malicious (Standard), suspicious oder clean.
	Verdict string `json:"verdict"`
	// RefreshMinutes legt fest, wie lange eine geladene Liste gilt (Standard 15).
	RefreshMinutes int `json:"refresh_minutes"`
	// AuthEnv nennt eine Umgebungsvariable, deren Wert als Authorization-Header
	// gesendet wird (z. B. ein MISP-Auth-Key). Der Wert steht nie in der Datei.
	AuthEnv string `json:"auth_env"`
}

const (
	listDefaultRefresh = 15 * time.Minute
	// Ist der Webserver nicht erreichbar, gilt die letzte Liste noch so lange,
	// mit sichtbarem Hinweis. Danach wird die Quelle als Fehler angezeigt.
	listMaxAge = 24 * time.Hour
	// Nach einem Fehlschlag frühestens nach dieser Zeit erneut laden.
	listRetry = time.Minute
	// ListIDPrefix trennt lokale Listen von den eingebauten Quellen.
	ListIDPrefix = "liste-"
)

var (
	reListID  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)
	reEnvName = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
	allTypes  = []ioc.Type{ioc.MD5, ioc.SHA1, ioc.SHA256, ioc.URL, ioc.Domain, ioc.IPv4, ioc.IPv6}
)

// ListStatus beschreibt den Zustand einer lokalen Liste für die Oberfläche.
type ListStatus struct {
	URL     string    `json:"url"`
	Group   string    `json:"group"`
	Verdict string    `json:"verdict"`
	Refresh int       `json:"refresh_minutes"`
	Entries int       `json:"entries"`
	Fetched time.Time `json:"fetched,omitzero"`
	Error   string    `json:"error,omitempty"`
}

// NewLocalList prüft die Konfiguration und erstellt die Quelle. Die Liste wird
// erst bei der ersten Prüfung geladen.
func NewLocalList(lc ListConfig) (*Source, error) {
	src, _, err := newLocalList(lc)
	return src, err
}

// LoadLocalList erstellt die Quelle und lädt die Liste sofort. So zeigt sich
// vor dem Speichern, ob die Adresse stimmt und die Datei Werte enthält.
func LoadLocalList(ctx context.Context, c *Client, lc ListConfig) (*Source, int, error) {
	src, l, err := newLocalList(lc)
	if err != nil {
		return nil, 0, err
	}
	// Eine neue Liste hat keinen älteren Stand, ein Fehlschlag kommt also
	// immer als Fehler zurück.
	data, _, _, err := l.load(ctx, c, false)
	if err != nil {
		return nil, 0, err
	}
	return src, data.count, nil
}

func newLocalList(lc ListConfig) (*Source, *localList, error) {
	if !reListID.MatchString(lc.ID) {
		return nil, nil, fmt.Errorf("Liste: ungültige id %q (nur a-z, 0-9, - und _, höchstens 40 Zeichen)", lc.ID)
	}
	u, err := url.Parse(lc.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, nil, fmt.Errorf("Liste %s: Adresse muss mit http:// oder https:// beginnen", lc.ID)
	}
	if u.User != nil {
		return nil, nil, fmt.Errorf("Liste %s: Zugangsdaten gehören nicht in die Adresse", lc.ID)
	}
	verdict := Malicious
	switch strings.ToLower(strings.TrimSpace(lc.Verdict)) {
	case "", "malicious":
	case "suspicious":
		verdict = Suspicious
	case "clean":
		verdict = Clean
	default:
		return nil, nil, fmt.Errorf("Liste %s: verdict muss malicious, suspicious oder clean sein", lc.ID)
	}
	refresh := listDefaultRefresh
	if lc.RefreshMinutes != 0 {
		if lc.RefreshMinutes < 1 || lc.RefreshMinutes > 1440 {
			return nil, nil, fmt.Errorf("Liste %s: refresh_minutes muss zwischen 1 und 1440 liegen", lc.ID)
		}
		refresh = time.Duration(lc.RefreshMinutes) * time.Minute
	}
	var auth string
	if lc.AuthEnv != "" {
		// Der Token würde bei http:// unverschlüsselt übertragen.
		if u.Scheme != "https" {
			return nil, nil, fmt.Errorf("Liste %s: auth_env nur mit einer https://-Adresse", lc.ID)
		}
		if !reEnvName.MatchString(lc.AuthEnv) {
			return nil, nil, fmt.Errorf("Liste %s: auth_env %q ist kein gültiger Variablenname", lc.ID, lc.AuthEnv)
		}
		if auth = os.Getenv(lc.AuthEnv); auth == "" {
			return nil, nil, fmt.Errorf("Liste %s: Umgebungsvariable %s ist leer", lc.ID, lc.AuthEnv)
		}
	}
	name := strings.TrimSpace(lc.Name)
	if name == "" {
		name = lc.ID
	}
	group := strings.TrimSpace(lc.Group)
	if group == "" {
		group = lc.ID
	}
	l := &localList{name: name, url: lc.URL, auth: auth, refresh: refresh, verdict: verdict, group: group}
	return &Source{
		ID: ListIDPrefix + lc.ID, Name: name, Group: "liste:" + group,
		Types:        allTypes,
		License:      "Lokale Liste, die Abfrage bleibt im Firmennetz",
		Local:        true,
		Check:        l.check,
		ListStatus:   l.status,
		Download:     l.download,
		Test:         l.test,
		SupportsType: l.supports,
	}, l, nil
}

type listData struct {
	types    map[ioc.Type]bool
	entries  map[string]struct{}
	prefixes []netip.Prefix
	count    int
}

type localList struct {
	name, url, auth string
	group           string
	refresh         time.Duration
	verdict         Verdict

	// mu schützt nur den Zustand. Der Download läuft ohne Sperre, damit
	// Statusabfragen und neue Prüfungen nicht auf einen langsamen Server warten.
	mu      sync.Mutex
	data    *listData
	fetched time.Time
	tried   time.Time
	lastErr error
	// loading ist gesetzt, solange ein Download läuft, und wird danach
	// geschlossen. Weitere Prüfungen warten darauf statt selbst zu laden.
	loading chan struct{}
}

// supports entscheidet nach dem Inhalt der zuletzt geladenen Liste. Ist die
// Liste noch nicht geladen oder abgelaufen, gilt jeder Typ: Die Prüfung lädt
// sie dann neu, so werden auch neu hinzugekommene Typen und zuvor leere Listen
// erkannt. URLs werden auch gefragt, wenn die Liste Domains oder IPs enthält
// (Treffer über den Host).
func (l *localList) supports(t ioc.Type) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.data == nil || time.Since(l.fetched) >= l.refresh {
		return true
	}
	d := l.data.types
	return d[t] || (t == ioc.URL && (d[ioc.Domain] || d[ioc.IPv4] || d[ioc.IPv6]))
}

func (l *localList) status() ListStatus {
	l.mu.Lock()
	defer l.mu.Unlock()
	st := ListStatus{URL: l.url, Group: l.group, Verdict: string(l.verdict), Refresh: int(l.refresh / time.Minute), Fetched: l.fetched}
	if l.data != nil {
		st.Entries = l.data.count
	}
	if l.lastErr != nil {
		st.Error = l.lastErr.Error()
	}
	return st
}

// load liefert die Liste und ob sie veraltet ist. Es läuft höchstens ein
// Download zur Zeit, weitere Aufrufer warten darauf, solange ihr Kontext es
// zulässt. Schlägt das Laden fehl, gilt bis listMaxAge der letzte Stand.
func (l *localList) load(ctx context.Context, c *Client, force bool) (*listData, time.Time, bool, error) {
	for {
		l.mu.Lock()
		now := time.Now()
		if !force && l.data != nil && now.Sub(l.fetched) < l.refresh {
			data, fetched := l.data, l.fetched
			l.mu.Unlock()
			return data, fetched, false, nil
		}
		if !force && !l.tried.IsZero() && now.Sub(l.tried) < listRetry && l.lastErr != nil {
			data, fetched, stale, err := l.fallbackLocked(now)
			l.mu.Unlock()
			return data, fetched, stale, err
		}
		if wait := l.loading; wait != nil {
			l.mu.Unlock()
			select {
			case <-wait:
				force = false // der gerade beendete Download ist frisch
				continue
			case <-ctx.Done():
				return nil, time.Time{}, false, ctx.Err()
			}
		}
		done := make(chan struct{})
		l.loading = done
		l.mu.Unlock()

		data, err := l.fetch(ctx, c)

		l.mu.Lock()
		l.loading = nil
		close(done)
		now = time.Now()
		if err != nil && ctx.Err() != nil {
			// Abgebrochene Prüfung: kein Fehlschlag der Liste. Wartende
			// Aufrufer versuchen es selbst erneut.
			l.mu.Unlock()
			return nil, time.Time{}, false, ctx.Err()
		}
		if err != nil {
			l.tried, l.lastErr = now, fmt.Errorf("Lokale Liste konnte nicht geladen werden: %w", err)
			data, fetched, stale, err := l.fallbackLocked(now)
			l.mu.Unlock()
			return data, fetched, stale, err
		}
		l.data, l.fetched, l.tried, l.lastErr = data, now, now, nil
		l.mu.Unlock()
		return data, now, false, nil
	}
}

// fallbackLocked liefert nach einem Fehlschlag den letzten Stand, solange er
// jünger als listMaxAge ist, sonst den Fehler. l.mu muss gehalten werden.
func (l *localList) fallbackLocked(now time.Time) (*listData, time.Time, bool, error) {
	if l.data != nil && now.Sub(l.fetched) < listMaxAge {
		return l.data, l.fetched, true, nil
	}
	return nil, time.Time{}, false, l.lastErr
}

// fetch lädt und liest die Liste. Läuft ohne Sperre.
func (l *localList) fetch(ctx context.Context, c *Client) (*listData, error) {
	headers := map[string]string{"Accept": "text/plain, text/csv, */*"}
	if l.auth != "" {
		headers["Authorization"] = l.auth
	}
	code, body, err := c.do(ctx, http.MethodGet, l.url, headers, nil)
	if err == nil {
		err = httpError(code)
	}
	if err == nil && len(body) >= maxBody {
		err = fmt.Errorf("Liste ist größer als %d MB", maxBody>>20)
	}
	if err != nil {
		return nil, err
	}
	data, lines := parseList(body)
	if data.count == 0 && lines > 0 {
		return nil, errors.New("Liste enthält keine erkennbaren Werte")
	}
	return data, nil
}

// parseList liest einen Wert pro Zeile. Leerzeilen und Kommentare (#) werden
// übersprungen. Bei CSV- oder Tab-Zeilen zählt der erste erkennbare Wert, so
// funktionieren MISP-Textexporte genauso wie einfache CSV-Exporte.
func parseList(body []byte) (*listData, int) {
	d := &listData{entries: map[string]struct{}{}, types: map[ioc.Type]bool{}}
	body = bytes.TrimPrefix(body, []byte("\xef\xbb\xbf"))
	lines := 0
	for _, raw := range strings.Split(string(body), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		lines++
		if added := d.add(line); added {
			continue
		}
		for _, field := range strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ';' || r == '\t' || r == ' ' || r == '|' }) {
			if d.add(strings.Trim(field, `"' `)) {
				break
			}
		}
	}
	return d, lines
}

func (d *listData) add(v string) bool {
	if p, err := netip.ParsePrefix(v); err == nil {
		p = p.Masked()
		if p.IsSingleIP() {
			return d.add(p.Addr().String())
		}
		d.prefixes = append(d.prefixes, p)
		if p.Addr().Is4() {
			d.types[ioc.IPv4] = true
		} else {
			d.types[ioc.IPv6] = true
		}
		d.count++
		return true
	}
	in, ok := ioc.Classify(v, ioc.Options{})
	if !ok {
		return false
	}
	d.types[in.Type] = true
	k := listKey(in.Type, in.Value)
	if _, dup := d.entries[k]; !dup {
		d.entries[k] = struct{}{}
		d.count++
	}
	return true
}

// listKey vergleicht URLs ohne Schema, damit http:// und https:// derselben
// Adresse auf denselben Listeneintrag treffen.
func listKey(t ioc.Type, v string) string {
	if t == ioc.URL {
		v = strings.TrimPrefix(strings.TrimPrefix(v, "https://"), "http://")
	}
	return string(t) + "|" + v
}

// test lädt die Liste sofort neu und meldet einen Fehlschlag, auch wenn der
// letzte Stand weiter gilt.
func (l *localList) test(ctx context.Context, c *Client, _ string) error {
	start := time.Now()
	if _, _, _, err := l.load(ctx, c, true); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lastErr != nil && !l.tried.Before(start) {
		return l.lastErr
	}
	return nil
}

func (l *localList) download() Fetch {
	l.mu.Lock()
	defer l.mu.Unlock()
	f := Fetch{Attempt: l.tried, Success: l.fetched}
	if l.lastErr != nil {
		f.Class = ErrorClass(l.lastErr)
	}
	return f
}

func (l *localList) check(ctx context.Context, c *Client, _ string, in ioc.Indicator) (Finding, error) {
	data, fetched, stale, err := l.load(ctx, c, false)
	if err != nil {
		return Finding{}, err
	}
	hit, via := l.match(data, in)
	f := Finding{Verdict: NotFound, Summary: "Nicht auf der lokalen Liste"}
	if hit {
		f.Verdict = l.verdict
		f.Summary = "Steht auf der lokalen Liste"
		if l.verdict == Clean {
			f.Summary = "Steht auf der lokalen Ausnahmeliste"
		}
	}
	f.Details = addKV(f.Details, "Liste", l.name)
	f.Details = addKV(f.Details, "Treffer über", via)
	f.Details = addKV(f.Details, "Einträge", strconv.Itoa(data.count))
	f.Details = addKV(f.Details, "Stand der Liste", fetched.UTC().Format("2006-01-02 15:04 UTC"))
	if stale {
		f.Warnings = append(f.Warnings, "Lokale Liste "+l.name+" ist nicht erreichbar, verwendet wird der Stand von "+fetched.UTC().Format("2006-01-02 15:04 UTC"))
	}
	return f, nil
}

func (l *localList) match(d *listData, in ioc.Indicator) (bool, string) {
	if _, ok := d.entries[listKey(in.Type, in.Value)]; ok {
		return true, ""
	}
	switch {
	case in.Type.IsIP():
		if addr, err := netip.ParseAddr(in.Value); err == nil {
			for _, p := range d.prefixes {
				if p.Contains(addr) {
					return true, "Netz " + p.String()
				}
			}
		}
	case in.Type == ioc.URL && in.Host != "":
		host, ok := ioc.Classify(in.Host, ioc.Options{})
		if !ok {
			return false, ""
		}
		if hit, _ := l.match(d, host); hit {
			return true, "Host " + in.Host
		}
	}
	return false, ""
}
