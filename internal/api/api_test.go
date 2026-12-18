package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/lucioerlan/model-policy-plane/internal/policy"
)

// Unit tests provide the chain normally established by the mTLS listener.
func TestGateAndAudit(t *testing.T) {
	id := "spiffe://example.org/ns/inference/sa/router"
	uri, err := url.Parse(id)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	cert := &x509.Certificate{URIs: []*url.URL{uri}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	input := policy.Input{Tenant: "north", Class: "internal", Target: "small", Region: "sa-east-1", Action: "model.invoke"}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := &policy.Store{Key: pub, Audience: "app", Floor: 1}
	publish := func(revision uint64) {
		b, err := json.Marshal(policy.Bundle{Audience: "app", Revision: revision, Starts: cert.NotBefore, Expires: cert.NotAfter, Stable: []policy.Rule{{Subject: id, Input: input}}})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := policy.Sign(b, key)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Install(signed, now); err != nil {
			t.Fatal(err)
		}
	}
	publish(1)
	var audit bytes.Buffer
	a := API{Store: store, Slots: make(chan struct{}, 1), Audit: slog.New(slog.NewJSONHandler(&audit, nil))}
	call := func(tlsOK bool, status int, expected bool) {
		t.Helper()
		body, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", "/v1/authorize", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if tlsOK {
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		var out response
		if json.Unmarshal(w.Body.Bytes(), &out) != nil || w.Code != status || out.Allow != expected || len(out.ID) != 32 {
			t.Fatalf("unexpected response %d %s", w.Code, w.Body.String())
		}
	}
	call(false, 403, false)
	call(true, 200, true)
	a.Gate = func(context.Context, policy.Rule) (bool, error) { return false, nil }
	call(true, 200, false)
	a.Gate = func(context.Context, policy.Rule) (bool, error) { return false, io.EOF }
	call(true, 503, false)
	a.Gate = func(context.Context, policy.Rule) (bool, error) { publish(2); return true, nil }
	call(true, 503, false)
	for _, secret := range []string{id, input.Tenant, input.Target, input.Region} {
		if strings.Contains(audit.String(), secret) {
			t.Fatal("metadata in audit")
		}
	}
}
