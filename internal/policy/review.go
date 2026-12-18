package policy

import (
	"crypto/ed25519"
	"time"
)

// Counts describes exact grants in the effective policy at one instant.
// A disabled candidate can contain dormant grants. They are considered only
// if the runtime subject assignment actually selects that candidate.
type Counts struct {
	Added    int `json:"added"`
	Removed  int `json:"removed"`
	Retained int `json:"retained"`
}

type Review struct {
	From            uint64 `json:"from"`
	To              uint64 `json:"to"`
	Models          Counts `json:"model_invoke"`
	Tools           Counts `json:"tool_call"`
	ChangedSubjects int    `json:"changed_subjects"`
}

func (r Review) Expands() bool {
	return r.Models.Added+r.Tools.Added > 0
}

// Compare verifies two signed envelopes without touching the serving store.
// Both snapshots must be live at the supplied instant. The runtime acceptance
// floor is supplied by the operator, as it is for the serving process.
func Compare(key ed25519.PublicKey, audience string, floor uint64, before, after []byte, now time.Time) (Review, error) {
	isolated := Store{Key: key, Audience: audience, Floor: floor}
	if err := isolated.Install(before, now); err != nil {
		return Review{}, err
	}
	a := isolated.Load()
	if err := isolated.Install(after, now); err != nil {
		return Review{}, err
	}
	b := isolated.Load()
	// A repeated envelope is a valid idempotent server reload. A release review
	// requires forward progress even when both payloads have identical bytes.
	if b.Revision() <= a.Revision() {
		return Review{}, ErrStale
	}
	out := Review{From: a.Revision(), To: b.Revision()}
	changed := make(map[string]struct{})
	union := make(map[Rule]struct{})
	for _, set := range []map[Rule]bool{a.stable, a.next, b.stable, b.next} {
		for r := range set {
			union[r] = struct{}{}
		}
	}
	for r := range union {
		was := a.Evaluate(r, now).Allowed
		will := b.Evaluate(r, now).Allowed
		counts := &out.Models
		if r.Action == "tool.call" {
			counts = &out.Tools
		}
		if was != will {
			changed[r.Subject] = struct{}{}
		}
		switch {
		case was && will:
			counts.Retained++
		case was:
			counts.Removed++
		case will:
			counts.Added++
		}
	}
	out.ChangedSubjects = len(changed)
	return out, nil
}
