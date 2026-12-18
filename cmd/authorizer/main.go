package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"flag"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/lucioerlan/model-policy-plane/internal/api"
	"github.com/lucioerlan/model-policy-plane/internal/policy"
)

func read(path string) []byte {
	b, err := os.ReadFile(path)
	if err != nil {
		log.Fatal(err)
	}
	return b
}

func main() {
	floor := flag.Uint64("floor", 1, "minimum signed revision")
	audience := flag.String("audience", "", "deployment identifier")
	useOPA := flag.Bool("opa", false, "require local OPA approval")
	dir := flag.String("dir", "/policy", "directory of trust, tls and bundle mounts")
	bind := flag.String("bind", "127.0.0.1", "IPv4 bind address")
	flag.Parse()
	if *floor == 0 || *audience == "" {
		log.Fatal("audience and nonzero floor required")
	}
	pub, err := hex.DecodeString(strings.TrimSpace(string(read(*dir + "/trust/public.hex"))))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		log.Fatal("expected a hexadecimal Ed25519 public key")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(read(*dir + "/trust/client-ca.crt")) {
		log.Fatal("no trusted client CAs")
	}
	router := &api.API{
		Store: &policy.Store{Key: pub, Audience: *audience, Floor: *floor},
		Slots: make(chan struct{}, 128),
		Audit: slog.New(slog.NewJSONHandler(os.Stdout, nil)),
	}
	if *useOPA {
		router.Gate = api.OPA()
	}
	load := func() {
		f, err := os.Open(*dir + "/bundle/signed.json")
		if err == nil {
			defer f.Close()
			b, e := io.ReadAll(io.LimitReader(f, policy.MaxSize+1))
			err = e
			if err == nil {
				err = router.Store.Install(b, time.Now())
			}
		}
		if err != nil {
			router.ReloadFailures.Add(1)
			router.Audit.Warn("policy reload rejected")
		}
	}
	load()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				load()
			case <-ctx.Done():
				return
			}
		}
	}()
	srv := &http.Server{
		Addr: *bind + ":8443", Handler: router,
		ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 4 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
			SessionTicketsDisabled: true,
		},
	}
	admin := &http.Server{Addr: *bind + ":9090", Handler: router.Admin(),
		ReadTimeout: 2 * time.Second, WriteTimeout: 3 * time.Second, IdleTimeout: 15 * time.Second}
	failed := make(chan error, 2)
	go func() { failed <- srv.ListenAndServeTLS(*dir+"/tls/tls.crt", *dir+"/tls/tls.key") }()
	go func() { failed <- admin.ListenAndServe() }()
	select {
	case err := <-failed:
		log.Fatal(err)
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
		_ = admin.Shutdown(shutdown)
	}
}
