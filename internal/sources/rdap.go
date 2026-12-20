package sources

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"osint-check/internal/ioc"
)

// RDAP liefert öffentliche Registrierungsdaten einer Domain direkt von der
// zuständigen Registry. Welche Registry für welche Endung zuständig ist,
// steht in der offiziellen Liste der IANA. Ohne API-Key.
const (
	rdapBootstrapTTL = 24 * time.Hour
	rdapRetry        = 15 * time.Minute
	rdapYoung        = 30 // Tage: jüngere Domains gelten als verdächtig
)

type rdapDirectory struct {
	sem      chan struct{}
	servers  map[string]string // Endung -> Basis-URL der Registry
	fetched  time.Time
	failedAt time.Time
	lastErr  error
	// fetches hält den letzten echten Abruf je Server (IANA und Registries).
	mu      sync.Mutex
	fetches map[string]Fetch
}

// maxRDAPServers begrenzt die gemerkten Server; es gibt nur wenige Hundert.
const maxRDAPServers = 1000

func (d *rdapDirectory) record(server string, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.fetches == nil {
		d.fetches = map[string]Fetch{}
	}
	f, ok := d.fetches[server]
	if !ok && len(d.fetches) >= maxRDAPServers {
		return
	}
	f.Name, f.Attempt, f.Class = server, time.Now(), ""
	if err != nil {
		f.Class = ErrorClass(err)
	} else {
		f.Success = f.Attempt
	}
	d.fetches[server] = f
}

func (d *rdapDirectory) registries() []Fetch {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]Fetch, 0, len(d.fetches))
	for _, f := range d.fetches {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// test lädt das Verzeichnis der IANA sofort neu. Registries werden dabei nicht
// abgefragt, ihr Status entsteht nur aus echten Prüfungen.
func (d *rdapDirectory) test(ctx context.Context, c *Client) error {
	select {
	case d.sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-d.sem }()
	servers, err := fetchRDAPBootstrap(ctx, c)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	d.record(SafeHost(c.base("https://data.iana.org/rdap")), err)
	if err != nil {
		return err
	}
	d.servers, d.fetched, d.lastErr = servers, time.Now(), nil
	return nil
}

func newRDAP() *Source {
	dir := &rdapDirectory{sem: make(chan struct{}, 1)}
	return &Source{
		ID: "rdap", Name: "Domain-Alter (RDAP)", Group: "rdap",
		Types:   []ioc.Type{ioc.Domain, ioc.URL},
		Limit:   Limit{PerMinute: 30},
		License: "Öffentliche Registry-Daten, ohne API-Key",
		Check: func(ctx context.Context, c *Client, _ string, in ioc.Indicator) (Finding, error) {
			return dir.check(ctx, c, in)
		},
		Test: func(ctx context.Context, c *Client, _ string) error {
			return dir.test(ctx, c)
		},
		Registries: dir.registries,
	}
}

func (d *rdapDirectory) load(ctx context.Context, c *Client) (map[string]string, error) {
	select {
	case d.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-d.sem }()
	if d.servers != nil && time.Since(d.fetched) < rdapBootstrapTTL {
		return d.servers, nil
	}
	if d.lastErr != nil && time.Since(d.failedAt) < rdapRetry {
		return nil, d.lastErr
	}
	servers, err := fetchRDAPBootstrap(ctx, c)
	if ctx.Err() == nil {
		d.record(SafeHost(c.base("https://data.iana.org/rdap")), err)
	}
	if err != nil {
		if ctx.Err() == nil {
			d.failedAt, d.lastErr = time.Now(), fmt.Errorf("RDAP-Verzeichnis der IANA konnte nicht geladen werden: %w", err)
			return nil, d.lastErr
		}
		return nil, err
	}
	d.servers, d.fetched, d.lastErr = servers, time.Now(), nil
	return servers, nil
}

func fetchRDAPBootstrap(ctx context.Context, c *Client) (map[string]string, error) {
	code, data, err := c.do(ctx, http.MethodGet, c.base("https://data.iana.org/rdap")+"/dns.json", nil, nil)
	if err == nil {
		err = httpError(code)
	}
	if err != nil {
		return nil, err
	}
	var boot struct {
		Services [][][]string `json:"services"`
	}
	if err := decode(data, &boot); err != nil {
		return nil, err
	}
	servers := map[string]string{}
	for _, svc := range boot.Services {
		if len(svc) != 2 {
			continue
		}
		base := ""
		for _, u := range svc[1] {
			// Nur HTTPS-Server der Registries, keine anderen Schemata.
			if p, err := url.Parse(u); err == nil && p.Scheme == "https" && p.Host != "" && p.User == nil {
				base = strings.TrimSuffix(u, "/") + "/"
				break
			}
		}
		if base == "" {
			continue
		}
		for _, tld := range svc[0] {
			servers[strings.ToLower(tld)] = base
		}
	}
	if len(servers) == 0 {
		return nil, errors.New("Verzeichnis ist leer")
	}
	return servers, nil
}

type rdapDomain struct {
	LDHName string `json:"ldhName"`
	Events  []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
}

func (d *rdapDirectory) check(ctx context.Context, c *Client, in ioc.Indicator) (Finding, error) {
	host := in.Value
	if in.Type == ioc.URL {
		host = in.Host
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	name, suffixErr := publicsuffix.EffectiveTLDPlusOne(host)
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil || suffixErr != nil {
		return Finding{Verdict: NotFound, Summary: "Kein Domainname"}, nil
	}
	servers, err := d.load(ctx, c)
	if err != nil {
		return Finding{}, err
	}
	base, ok := servers[name[strings.LastIndexByte(name, '.')+1:]]
	if !ok {
		return Finding{Verdict: Info, Summary: "Für diese Endung gibt es keinen RDAP-Dienst"}, nil
	}
	r, found, err := d.lookup(ctx, c, base, name)
	if err != nil {
		return Finding{}, err
	}
	if !found {
		return Finding{Verdict: NotFound, Summary: "Domain bei der Registry nicht gefunden"}, nil
	}
	return rdapFinding(name, r, time.Now()), nil
}

// lookup fragt die Registry und merkt sich das Ergebnis je Server. HTTP 404
// ist eine reguläre Antwort.
func (d *rdapDirectory) lookup(ctx context.Context, c *Client, base, name string) (rdapDomain, bool, error) {
	var r rdapDomain
	code, data, err := c.do(ctx, http.MethodGet, base+"domain/"+url.PathEscape(name), map[string]string{"Accept": "application/rdap+json, application/json"}, nil)
	notFound := err == nil && code == http.StatusNotFound
	if err == nil && !notFound {
		if err = httpError(code); err == nil {
			err = decode(data, &r)
		}
		// RFC 9083: Domain-Objekte nennen ihren Namen in ldhName. Fehlt er
		// oder gehört die Antwort zu einer anderen Domain, ist sie unbrauchbar.
		if err == nil && r.LDHName == "" {
			err = errIncomplete
		} else if err == nil && !strings.EqualFold(strings.TrimSuffix(r.LDHName, "."), name) {
			err = errOtherIndicator
		}
	}
	if ctx.Err() == nil {
		d.record(SafeHost(base), err)
	}
	return r, !notFound, err
}

func rdapFinding(name string, r rdapDomain, now time.Time) Finding {
	var registered, expires time.Time
	for _, e := range r.Events {
		t, err := time.Parse(time.RFC3339, e.Date)
		if err != nil {
			continue
		}
		switch e.Action {
		case "registration":
			registered = t
		case "expiration":
			expires = t
		}
	}
	f := Finding{}
	f.Details = addKV(f.Details, "Domain", name)
	if registered.IsZero() {
		f.Verdict, f.Summary = Info, "Registrierungsdatum nicht veröffentlicht"
		return f
	}
	days := int(now.Sub(registered).Hours() / 24)
	date := registered.UTC().Format("2006-01-02")
	f.Details = addKV(f.Details, "Registriert", date)
	if !expires.IsZero() {
		f.Details = addKV(f.Details, "Läuft ab", expires.UTC().Format("2006-01-02"))
	}
	if days < rdapYoung {
		f.Verdict, f.Summary = Suspicious, fmt.Sprintf("Neu registriert am %s (%d Tage alt)", date, days)
		return f
	}
	f.Verdict, f.Summary = Info, fmt.Sprintf("Registriert am %s (%d Tage alt)", date, days)
	return f
}
