// Package api serves the mTLS decision endpoint and a separate monitoring surface.
package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/lucioerlan/model-policy-plane/internal/policy"
)

type Gate func(context.Context, policy.Rule) (bool, error)

func OPA() Gate {
	client := &http.Client{
		Timeout:       200 * time.Millisecond,
		Transport:     &http.Transport{MaxConnsPerHost: 64, MaxIdleConnsPerHost: 16},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return func(ctx context.Context, rule policy.Rule) (bool, error) {
		body, err := json.Marshal(map[string]policy.Rule{"input": rule})
		if err != nil {
			return false, err
		}
		req, err := http.NewRequestWithContext(ctx, "POST", "http://127.0.0.1:8181/v1/data/plane/allow", bytes.NewReader(body))
		if err != nil {
			return false, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return false, err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
		var answer struct {
			Result *bool  `json:"result"`
			ID     string `json:"decision_id,omitempty"`
		}
		if err != nil || len(b) > 4096 || resp.StatusCode != http.StatusOK ||
			policy.Strict(b, &answer) != nil || answer.Result == nil {
			return false, policy.ErrBad
		}
		return *answer.Result, nil
	}
}

type API struct {
	Store                                           *policy.Store
	Gate                                            Gate
	Audit                                           *slog.Logger
	Slots                                           chan struct{}
	ReloadFailures                                  atomic.Uint64
	allow, deny, unavailable, differences, canaries atomic.Uint64
}

type response struct {
	Allow    bool   `json:"allow"`
	Revision uint64 `json:"revision"`
	ID       string `json:"decision_id"`
}

func (a *API) send(w http.ResponseWriter, d policy.Decision, status int) {
	var id [16]byte
	rand.Read(id[:])
	out := response{d.Allowed && status == http.StatusOK, d.Revision, hex.EncodeToString(id[:])}
	switch {
	case status >= 500:
		a.unavailable.Add(1)
	case out.Allow:
		a.allow.Add(1)
	default:
		a.deny.Add(1)
	}
	if d.Diff {
		a.differences.Add(1)
	}
	if d.Canary {
		a.canaries.Add(1)
	}
	a.Audit.Info("decision", "id", out.ID, "revision", d.Revision, "reason", d.Reason,
		"allow", out.Allow, "canary", d.Canary, "diff", d.Diff)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
}

func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.URL.Path != "/v1/authorize" || r.URL.RawQuery != "" ||
		r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Content-Encoding") != "" {
		a.send(w, policy.Decision{Reason: "protocol"}, 400)
		return
	}
	select {
	case a.Slots <- struct{}{}:
		defer func() { <-a.Slots }()
	default:
		a.send(w, policy.Decision{Reason: "busy"}, 503)
		return
	}
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 ||
		len(r.TLS.PeerCertificates[0].URIs) != 1 {
		a.send(w, policy.Decision{Reason: "identity"}, 403)
		return
	}
	cert := r.TLS.PeerCertificates[0]
	chain := r.TLS.VerifiedChains[0]
	var input policy.Input
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
	if err != nil || policy.Strict(body, &input) != nil || !input.Valid() {
		a.send(w, policy.Decision{Reason: "input"}, 400)
		return
	}
	rule := policy.Rule{Subject: cert.URIs[0].String(), Input: input}
	current := a.Store.Load()
	now := time.Now()
	d := current.Evaluate(rule, now)
	status := 200
	if d.Reason == "stale" {
		status = 503
	}
	if d.Allowed && a.Gate != nil {
		allowed, err := a.Gate(r.Context(), rule)
		if err != nil {
			d.Allowed, d.Reason, status = false, "gate_unavailable", 503
		} else if !allowed {
			d.Allowed, d.Reason = false, "gate_denied"
		}
	}
	// A slow gate can cross both a policy activation boundary and certificate expiry.
	now = time.Now()
	if d.Allowed && (!current.Live(now) || current != a.Store.Load()) {
		d.Allowed, d.Reason, status = false, "superseded", 503
	}
	for _, c := range chain {
		if now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
			d.Allowed, d.Reason, status = false, "identity", 403
			break
		}
	}
	a.send(w, d, status)
}

func (a *API) Admin() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /live", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	m.HandleFunc("GET /ready", func(w http.ResponseWriter, r *http.Request) {
		if !a.Store.Load().Live(time.Now()) {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(200)
	})
	m.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		s := a.Store.Load()
		fmt.Fprintf(w, "mpp_policy_revision %d\nmpp_policy_ttl_seconds %.3f\n", s.Revision(), s.TTL(time.Now()))
		fmt.Fprintf(w, "mpp_rejected_reloads_total %d\nmpp_inflight %d\n", a.ReloadFailures.Load(), len(a.Slots))
		fmt.Fprintf(w, "mpp_policy_diff_total %d\nmpp_canary_total %d\n", a.differences.Load(), a.canaries.Load())
		fmt.Fprintf(w, "mpp_decisions_total{outcome=\"allow\"} %d\n", a.allow.Load())
		fmt.Fprintf(w, "mpp_decisions_total{outcome=\"deny\"} %d\n", a.deny.Load())
		fmt.Fprintf(w, "mpp_decisions_total{outcome=\"unavailable\"} %d\n", a.unavailable.Load())
	})
	return m
}
