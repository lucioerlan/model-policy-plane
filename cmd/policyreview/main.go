// Command policyreview compares signed policies without access to a signing seed.
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/lucioerlan/model-policy-plane/internal/policy"
)

func read(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > limit {
		return nil, policy.ErrBad
	}
	return raw, nil
}

func run(args []string, out, diagnostics io.Writer) int {
	flags := flag.NewFlagSet("policyreview", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	trust := flags.String("public-key", "", "trusted Ed25519 public key file (hex)")
	audience := flags.String("audience", "", "expected deployment audience")
	floor := flags.Uint64("floor", 1, "oldest permitted revision")
	before := flags.String("before", "", "current signed envelope")
	after := flags.String("after", "", "proposed signed envelope")
	report := flags.Bool("report-only", false, "report added grants without failing the gate")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *trust == "" || *audience == "" || *before == "" || *after == "" {
		fmt.Fprintln(diagnostics, "usage: policyreview -public-key FILE -audience NAME -before FILE -after FILE [-floor N] [-report-only]")
		return 2
	}
	keyBytes, err := read(*trust, 256)
	key, decodeErr := hex.DecodeString(strings.TrimSpace(string(keyBytes)))
	if err != nil || decodeErr != nil || len(key) != ed25519.PublicKeySize {
		fmt.Fprintln(diagnostics, "invalid verification key")
		return 2
	}
	current, err1 := read(*before, policy.MaxSize)
	proposed, err2 := read(*after, policy.MaxSize)
	if err1 != nil || err2 != nil {
		fmt.Fprintln(diagnostics, "cannot read bounded signed input")
		return 2
	}
	review, err := policy.Compare(ed25519.PublicKey(key), *audience, *floor, current, proposed, time.Now())
	if err != nil {
		fmt.Fprintln(diagnostics, "review rejected:", err)
		return 2
	}
	if err := json.NewEncoder(out).Encode(review); err != nil {
		fmt.Fprintln(diagnostics, "cannot write review")
		return 2
	}
	if review.Expands() && !*report {
		return 1
	}
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
