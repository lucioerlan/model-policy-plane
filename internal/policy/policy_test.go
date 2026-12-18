package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"
)

var now = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
var read = Rule{"spiffe://example.org/ns/inference/sa/router", Input{"north", "tool.call", "inventory-read", "sa-east-1", "public"}}

func fixture(t *testing.T) (*Store, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &Store{Key: pub, Audience: "inference", Floor: 2}, key
}

func signed(t *testing.T, key ed25519.PrivateKey, rev uint64, rollout int) []byte {
	t.Helper()
	raw, err := json.Marshal(Bundle{
		Audience: "inference", Revision: rev, Starts: now, Expires: now.Add(time.Hour),
		Stable: []Rule{read}, Candidate: []Rule{{read.Subject, Input{"north", "model.invoke", "small", "sa-east-1", "internal"}}},
		Canary: rollout,
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := Sign(raw, key)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestShadowAndCutover(t *testing.T) {
	s, key := fixture(t)
	if s.Load().Evaluate(read, now).Allowed {
		t.Fatal("cold start")
	}
	if err := s.Install(signed(t, key, 2, 0), now); err != nil {
		t.Fatal(err)
	}
	before := s.Load()
	if d := before.Evaluate(read, now); !d.Allowed || !d.Diff || d.Canary {
		t.Fatal(d)
	}
	for _, other := range []Rule{
		{"spiffe://example.org/ns/inference/sa/other", read.Input},
		{read.Subject, Input{"south", "tool.call", "inventory-read", "sa-east-1", "public"}},
		{read.Subject, Input{"north", "tool.call", "inventory-read", "sa-east-1", "personal"}},
		{read.Subject, Input{"north", "tool.call", "inventory-read", "us-east-1", "public"}},
	} {
		if before.Evaluate(other, now).Allowed {
			t.Fatal("grant escaped tuple")
		}
	}
	if err := s.Install(signed(t, key, 3, 100), now); err != nil {
		t.Fatal(err)
	}
	if d := s.Load().Evaluate(read, now); d.Allowed || !d.Diff || !d.Canary {
		t.Fatal(d)
	}
	if !before.Evaluate(read, now).Allowed || before.Evaluate(read, now.Add(time.Hour)).Allowed {
		t.Fatal("snapshot mutated or expiration inclusive")
	}
}

func TestExplicitEmptyCandidateSurvivesEncoding(t *testing.T) {
	s, key := fixture(t)
	raw, err := json.Marshal(Bundle{
		Audience: "inference", Revision: 2, Starts: now, Expires: now.Add(time.Hour),
		Stable: []Rule{read}, Candidate: []Rule{}, Canary: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := Sign(raw, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Install(b, now); err != nil {
		t.Fatal(err)
	}
	if d := s.Load().Evaluate(read, now); d.Allowed || !d.Canary || !d.Diff {
		t.Fatal(d)
	}
}

func TestTrustAndRevision(t *testing.T) {
	s, key := fixture(t)
	_, other := fixture(t)
	good := signed(t, key, 2, 0)
	if err := s.Install(good, now); err != nil {
		t.Fatal(err)
	}
	if err := s.Install(good, now); err != nil {
		t.Fatal("idempotent reload", err)
	}
	if !errors.Is(s.Install(signed(t, other, 3, 0), now), ErrTrust) {
		t.Fatal("signer")
	}
	for _, b := range [][]byte{signed(t, key, 1, 0), signed(t, key, 2, 1)} {
		if !errors.Is(s.Install(b, now), ErrStale) {
			t.Fatal("rollback or equivocation")
		}
	}
	if s.Load().Revision() != 2 {
		t.Fatal("active revision changed")
	}
}

func TestRacingUpdates(t *testing.T) {
	s, key := fixture(t)
	var wg sync.WaitGroup
	for i := 2; i <= 50; i++ {
		b := signed(t, key, uint64(i), i)
		wg.Add(1)
		go func() { defer wg.Done(); _ = s.Install(b, now); _ = s.Load().Evaluate(read, now) }()
	}
	wg.Wait()
	if s.Load().Revision() != 50 {
		t.Fatal("lost max revision")
	}
}

func TestStrictJSON(t *testing.T) {
	for _, in := range []string{
		`{"class":"internal","class":"public"}`,
		`{"Class":"internal"}`, `{"class":null}`, `{} {}`, `{"extra":"metadata"}`,
	} {
		var i Input
		if Strict([]byte(in), &i) == nil {
			t.Fatal("invalid schema accepted")
		}
	}
}
