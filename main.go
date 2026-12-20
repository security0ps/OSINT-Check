//go:build linux

// OSINT-Check prüft URLs, Hashes, IPs und Domains parallel bei mehreren
// Threat-Intelligence-Diensten. Docker-Dienst mit Weboberfläche
// hinter einem HTTPS-Proxy.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"osint-check/internal/config"
	"osint-check/internal/engine"
	"osint-check/internal/ioc"
	"osint-check/internal/server"
	"osint-check/internal/sources"
)

var version = "1.6.0"

// commit wird beim Docker-Build gesetzt (ARG COMMIT), sonst bleibt er leer.
var commit = ""

func main() {
	trustProxy := flag.Bool("trust-proxy", false, "Dienst läuft hinter eigenem Reverse Proxy, der HTTPS beendet")
	flag.Parse()
	if err := run(*trustProxy); err != nil {
		fmt.Fprintln(os.Stderr, "Fehler:", err)
		os.Exit(1)
	}
}

func run(trustProxy bool) error {
	cfg, err := config.Load("/config/config.json")
	if err != nil {
		return err
	}
	if !trustProxy {
		return errors.New("HTTPS-Proxy (--trust-proxy) erforderlich")
	}
	credentials, err := server.OpenCredentials("/data", cfg.Password)
	if err != nil {
		return err
	}
	credentials.ApplyKeys(cfg.Keys)
	listener, err := net.Listen("tcp", ":8484")
	if err != nil {
		return err
	}
	defer listener.Close()

	var cfgs []*engine.SourceConfig
	all := sources.All()
	for _, lc := range cfg.LocalLists {
		src, err := sources.NewLocalList(lc)
		if err != nil {
			return err
		}
		for _, other := range all {
			if other.ID == src.ID {
				return fmt.Errorf("local_lists: id %q ist doppelt", lc.ID)
			}
		}
		all = append(all, src)
	}
	// In der Weboberfläche angelegte Listen. Eine fehlerhafte oder doppelte
	// Liste verhindert den Start nicht, sie wird nur übersprungen.
	if credentials != nil {
	web:
		for _, lc := range credentials.WebLists() {
			src, err := sources.NewLocalList(lc)
			if err != nil {
				log.Printf("Lokale Liste %s aus der Weboberfläche übersprungen: %v", lc.ID, err)
				continue
			}
			for _, other := range all {
				if other.ID == src.ID {
					log.Printf("Lokale Liste %s aus der Weboberfläche übersprungen: id auch in der config.json", lc.ID)
					continue web
				}
			}
			all = append(all, src)
		}
	}
	var disabled []server.DisabledSource
	for _, src := range all {
		if cfg.Disabled(src.ID) {
			disabled = append(disabled, server.DisabledSource{ID: src.ID, Name: src.Name})
			continue
		}
		if l, ok := cfg.Limits[src.ID]; ok {
			src.Limit = l
		}
		key := cfg.Keys[src.KeyName]
		cfgs = append(cfgs, &engine.SourceConfig{Source: src, Key: key, Limiter: engine.NewLimiter(src.Limit)})
	}
	eng := engine.New(sources.NewClient(nil), cfgs, ioc.Options{InternalDomains: cfg.InternalDomains})
	handler := server.New(eng, server.Options{Version: version, MailDKIM: cfg.MailDKIMEnabled(), Credentials: credentials, Password: cfg.Password, TrustProxy: trustProxy, Disabled: disabled})

	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second}
	build := runtime.Version()
	if commit != "" {
		build = "Commit " + commit + ", " + build
	}
	log.Printf("OSINT-Check %s (%s) läuft auf Port 8484", version, build)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 1)
	go func() {
		errc <- srv.Serve(listener)
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		log.Println("Beende …")
		return srv.Shutdown(shutdown)
	}
}
