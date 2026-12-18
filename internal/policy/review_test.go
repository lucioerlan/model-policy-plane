package policy

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestReviewSubjectAssignment(t *testing.T) {
	s, key := fixture(t)
	a := signed(t, key, 2, 0)
	for _, percent := range []int{0, 1, 25, 50, 75, 99, 100} {
		b := signed(t, key, 3, percent)
		got, err := Compare(s.Key, "inference", 2, a, b, now)
		if err != nil {
			t.Fatal(err)
		}
		if s.Load() != nil {
			t.Fatal("review mutated the serving store")
		}
		runtime := Store{Key: s.Key, Audience: s.Audience}
		if err := runtime.Install(b, now); err != nil {
			t.Fatal(err)
		}
		want := Review{From: 2, To: 3, Tools: Counts{Retained: 1}}
		if runtime.Load().Evaluate(read, now).Canary {
			want.Tools = Counts{Removed: 1}
			want.Models.Added = 1
			want.ChangedSubjects = 1
		}
		if got != want {
			t.Errorf("%d percent: got %+v, want %+v", percent, got, want)
		}
	}
}

func TestReviewExplicitRevocation(t *testing.T) {
	s, key := fixture(t)
	before := signed(t, key, 2, 0)
	raw, err := json.Marshal(Bundle{
		Audience: s.Audience, Revision: 3, Starts: now, Expires: now.Add(time.Hour),
		Stable: []Rule{read}, Candidate: []Rule{}, Canary: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	after, err := Sign(raw, key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Compare(s.Key, s.Audience, 2, before, after, now)
	if err != nil || got.Expands() || got.Tools.Removed != 1 || got.ChangedSubjects != 1 {
		t.Fatalf("empty candidate: %+v %v", got, err)
	}
}

func TestReviewRejectsUntrustedOrNonIncreasingPairs(t *testing.T) {
	s, key := fixture(t)
	_, other := fixture(t)
	a := signed(t, key, 2, 0)
	b := signed(t, key, 3, 100)
	for _, tc := range []struct {
		before, after []byte
		audience      string
		at            time.Time
		want          error
	}{
		{a, a, s.Audience, now, ErrStale},
		{b, a, s.Audience, now, ErrStale},
		{a, b, s.Audience, now.Add(time.Hour), ErrStale},
		{a, b, "other", now, ErrBad},
		{a, signed(t, other, 3, 100), s.Audience, now, ErrTrust},
		{signed(t, other, 2, 0), b, s.Audience, now, ErrTrust},
	} {
		got, err := Compare(s.Key, tc.audience, 2, tc.before, tc.after, tc.at)
		if !errors.Is(err, tc.want) || got != (Review{}) {
			t.Errorf("expected rejection %v, got %v %+v", tc.want, err, got)
		}
	}
}
