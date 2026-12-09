package server

import (
	"errors"
	"io"
	"log"
	"mime"
	"net/http"

	"osint-check/internal/mail"
	"osint-check/internal/mailauth"
)

// mailResponse ist der Mailbericht plus die eigene DKIM-/DMARC-Prüfung.
type mailResponse struct {
	*mail.Report
	Verify *mailauth.Result `json:"verify,omitempty"`
}

// handleMail zerlegt eine hochgeladene .eml-Datei und liefert den Bericht
// samt Prüfwerten. Die Mail wird nur im Arbeitsspeicher gelesen und danach
// verworfen. Geprüft wird anschließend über /api/check mit den Werten, die
// die Oberfläche auswählt.
func (s *Server) handleMail(w http.ResponseWriter, r *http.Request) {
	// Eigener Inhaltstyp: Browser schicken ihn nicht ohne Vorabprüfung an
	// fremde Seiten, zusätzlich zur Herkunftsprüfung.
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "message/rfc822" {
		writeError(w, http.StatusUnsupportedMediaType, "mail_type", "Mail als message/rfc822 senden")
		return
	}
	select {
	case s.mailSlots <- struct{}{}:
		defer func() { <-s.mailSlots }()
	default:
		writeError(w, http.StatusTooManyRequests, "busy", "Gerade laufen zu viele Mail-Analysen, bitte gleich noch einmal versuchen")
		return
	}
	data, err := io.ReadAll(r.Body)
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "mail_too_large", mail.ErrTooLarge.Error())
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_request", "Ungültige Anfrage")
		return
	}
	rep, err := mail.Parse(data, s.eng.ParseOptions(), mail.DefaultLimits)
	switch {
	case errors.Is(err, mail.ErrTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, "mail_too_large", err.Error())
		return
	case err != nil:
		writeError(w, http.StatusBadRequest, "not_mail", mail.ErrNotMail.Error())
		return
	}
	out := mailResponse{Report: rep}
	if s.opt.MailDKIM {
		lookup := s.opt.MailLookup
		if lookup == nil {
			lookup = mailauth.SystemLookup
		}
		out.Verify = mailauth.Check(r.Context(), data, rep.FromDomain, lookup)
	}
	// Ins Log nur Mengen, nie Betreff, Adressen oder Links.
	log.Printf("Mail analysiert: %s, %d Links, %d Anhänge, %d Werte", s.clientIP(r), len(rep.Links), len(rep.Attachments), len(rep.Values))
	writeJSON(w, http.StatusOK, out)
}
