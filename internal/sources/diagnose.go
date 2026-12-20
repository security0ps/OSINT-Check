package sources

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Fehlerklassen für die Verbindungsdiagnose. Sie stehen nur als Schlüssel in
// der Oberfläche, nie mit Adressen, Proxys oder Fehlertexten des Systems.
const (
	ClassInvalidKey   = "invalid_key"        // HTTP 401 oder vom Dienst abgelehnter Key
	ClassPermission   = "missing_permission" // HTTP 403
	ClassRateLimit    = "rate_limit"         // HTTP 429 oder Limit des Dienstes
	ClassTLS          = "tls_untrusted"      // Zertifikat nicht vertrauenswürdig
	ClassDNS          = "dns"                // Name nicht auflösbar
	ClassProxy        = "proxy"              // Proxy nicht erreichbar oder lehnt ab
	ClassTimeout      = "timeout"
	ClassUnreachable  = "unreachable" // Verbindung abgelehnt oder abgebrochen
	ClassServiceError = "service_error"
	ClassMalformed    = "malformed" // Antwort unvollständig, falsch oder fremd
)

// sourceError trägt neben der bisherigen Meldung die Fehlerklasse.
type sourceError struct {
	msg, class string
	base       error
}

func (e *sourceError) Error() string { return e.msg }
func (e *sourceError) Unwrap() error { return e.base }

func classed(class, msg string, base error) error {
	return &sourceError{msg: msg, class: class, base: base}
}

// ErrorClass ordnet einen Fehler einer Quelle einer Klasse zu.
func ErrorClass(err error) string {
	var se *sourceError
	if errors.As(err, &se) {
		return se.class
	}
	switch {
	case errors.Is(err, ErrUnauthorized):
		return ClassInvalidKey
	case errors.Is(err, ErrRateLimited):
		return ClassRateLimit
	case errors.Is(err, context.DeadlineExceeded):
		return ClassTimeout
	}
	return ClassMalformed
}

// transportError übersetzt Fehler beim Verbindungsaufbau. Die Meldung nennt
// nur den Host des Dienstes, nie den Proxy oder die vollständige Adresse.
func transportError(ctx context.Context, err error, target string) error {
	host := SafeHost(target)
	var op *net.OpError
	var proxy *proxyError
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var timeout interface{ Timeout() bool }
	switch {
	case errors.As(err, &proxy) || (errors.As(err, &op) && op.Op == "proxyconnect"):
		return classed(ClassProxy, "Proxy-Verbindung fehlgeschlagen: "+host, nil)
	case errors.As(err, &cert) || errors.As(err, &unknown) || errors.As(err, &hostname) || errors.As(err, &invalid):
		return classed(ClassTLS, "TLS-Zertifikat nicht vertrauenswürdig: "+host, nil)
	case errors.As(err, &dns):
		return classed(ClassDNS, "Name des Dienstes nicht auflösbar: "+host, nil)
	case errors.As(err, &timeout) && timeout.Timeout():
		return classed(ClassTimeout, "Zeitüberschreitung beim Dienst", nil)
	case ctx.Err() != nil:
		return ctx.Err()
	}
	return classed(ClassUnreachable, "Dienst nicht erreichbar: "+host, nil)
}

// proxyError meldet eine Ablehnung durch den Proxy (CONNECT ohne HTTP 200).
type proxyError struct{ code int }

func (e *proxyError) Error() string { return fmt.Sprintf("proxy answered HTTP %d", e.code) }

func proxyConnectCheck(_ context.Context, _ *url.URL, _ *http.Request, resp *http.Response) error {
	if resp.StatusCode != http.StatusOK {
		return &proxyError{code: resp.StatusCode}
	}
	return nil
}

// defaultTransport ist der Standard-Transport von Go mit erkennbaren
// Proxy-Fehlern. Die Zertifikatsprüfung bleibt unverändert aktiv.
func defaultTransport() http.RoundTripper {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.OnProxyConnectResponse = proxyConnectCheck
	return t
}

// statusError meldet einen Fehler eines Dienstes anhand seines eigenen
// Statusfelds (abuse.ch). Abgelehnte Keys zählen als ungültiger Key.
func statusError(name, status string) error {
	msg := name + " meldet: " + status
	if strings.Contains(strings.ToLower(status), "auth") {
		return classed(ClassInvalidKey, msg, ErrUnauthorized)
	}
	return classed(ClassMalformed, msg, nil)
}

// Fetch beschreibt den letzten echten Abruf einer Liste oder Registry.
type Fetch struct {
	Name    string
	Attempt time.Time
	Success time.Time
	Class   string // leer, wenn der letzte Abruf gelang
}
