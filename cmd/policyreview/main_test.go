package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lucioerlan/model-policy-plane/internal/policy"
)

func TestGateExitAndReport(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, raw []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	start := time.Now().Add(-time.Minute)
	bundle := func(name string, revision uint64, grants []policy.Rule) string {
		t.Helper()
		raw, err := json.Marshal(policy.Bundle{
			Revision: revision, Audience: "test", Starts: start, Expires: start.Add(time.Hour), Stable: grants,
		})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := policy.Sign(raw, key)
		if err != nil {
			t.Fatal(err)
		}
		return write(name, signed)
	}
	grant := policy.Rule{
		Subject: "spiffe://example.org/ns/inference/sa/router",
		Input:   policy.Input{Tenant: "north", Action: "tool.call", Target: "inventory-read", Class: "public", Region: "sa-east-1"},
	}
	files := []string{bundle("one", 1, []policy.Rule{}), bundle("two", 2, []policy.Rule{grant}), bundle("three", 3, []policy.Rule{}), write("huge", make([]byte, policy.MaxSize+1))}
	common := []string{"-public-key", write("public", []byte(hex.EncodeToString(pub))), "-audience", "test"}
	for _, tc := range []struct {
		from, to int
		report   bool
		status   int
	}{
		{0, 1, false, 1}, {0, 1, true, 0}, {1, 2, false, 0}, {1, 1, false, 2}, {0, 3, true, 2},
	} {
		args := append(common, "-before", files[tc.from], "-after", files[tc.to])
		if tc.report {
			args = append(args, "-report-only")
		}
		var out, diag bytes.Buffer
		code := run(args, &out, &diag)
		if code != tc.status {
			t.Fatalf("got %d expected %d (%s)", code, tc.status, diag.String())
		}
		if code == 2 {
			if out.Len() != 0 || diag.Len() == 0 {
				t.Fatal("invalid input must emit diagnostics only")
			}
		} else if !json.Valid(out.Bytes()) || diag.Len() != 0 {
			t.Fatal("missing summary")
		}
		for _, sensitive := range []string{grant.Subject, grant.Tenant, grant.Target, grant.Region} {
			if strings.Contains(out.String()+diag.String(), sensitive) {
				t.Fatal("policy metadata in output")
			}
		}
	}
}
