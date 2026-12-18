// Package policy validates a signed, immutable authorization snapshot.
package policy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"sync/atomic"
	"time"
)

const MaxSize = 1 << 20

var (
	identifier = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	identity   = regexp.MustCompile(`^spiffe://[a-z0-9.-]+/ns/[a-z][a-z0-9-]{0,62}/sa/[a-z][a-z0-9-]{0,62}$`)
	field      = regexp.MustCompile(`^[a-z][a-z_]*$`)
	ErrBad     = errors.New("invalid document")
	ErrTrust   = errors.New("signature verification failed")
	ErrStale   = errors.New("bundle revision or time window rejected")
)

// Strict rejects multiple documents, case folding and ambiguous duplicate keys.
func Strict(data []byte, dst any) error {
	if len(data) == 0 || len(data) > MaxSize {
		return ErrBad
	}
	stream := json.NewDecoder(bytes.NewReader(data))
	stream.UseNumber()
	if check(stream, 0) != nil {
		return ErrBad
	}
	if _, err := stream.Token(); err != io.EOF {
		return ErrBad
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil {
		return ErrBad
	}
	return nil
}

func check(d *json.Decoder, depth int) error {
	t, err := d.Token()
	if err != nil || depth > 12 || t == nil {
		return ErrBad
	}
	switch t {
	case json.Delim('{'):
		seen := make(map[string]bool)
		for d.More() {
			k, err := d.Token()
			key, ok := k.(string)
			if err != nil || !ok || !field.MatchString(key) || seen[key] {
				return ErrBad
			}
			seen[key] = true
			if err := check(d, depth+1); err != nil {
				return err
			}
		}
		_, err = d.Token()
	case json.Delim('['):
		for d.More() {
			if err := check(d, depth+1); err != nil {
				return err
			}
		}
		_, err = d.Token()
	}
	return err
}

type Input struct {
	Tenant string `json:"tenant"`
	Action string `json:"action"`
	Target string `json:"target"`
	Region string `json:"region"`
	Class  string `json:"class"`
}

func (i Input) Valid() bool {
	return identifier.MatchString(i.Tenant) && identifier.MatchString(i.Target) &&
		identifier.MatchString(i.Region) &&
		(i.Action == "model.invoke" || i.Action == "tool.call") &&
		(i.Class == "public" || i.Class == "internal" || i.Class == "personal")
}

type Rule struct {
	Subject string `json:"subject"`
	Input
}

type Bundle struct {
	Audience  string    `json:"audience"`
	Revision  uint64    `json:"revision"`
	Starts    time.Time `json:"starts"`
	Expires   time.Time `json:"expires"`
	Stable    []Rule    `json:"stable"`
	Candidate []Rule    `json:"candidate,omitzero"` // nil skips comparison, [] compares against deny-all
	Canary    int       `json:"canary_percent"`
}

type envelope struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

const domain = "model-policy-plane/v1\x00"

type Snapshot struct {
	revision uint64
	starts   time.Time
	expires  time.Time
	canary   int
	hash     [32]byte
	stable   map[Rule]bool
	next     map[Rule]bool
}

func index(rules []Rule) (map[Rule]bool, error) {
	m := make(map[Rule]bool, len(rules))
	for _, rule := range rules {
		if !identity.MatchString(rule.Subject) || !rule.Valid() || m[rule] {
			return nil, ErrBad
		}
		m[rule] = true
	}
	return m, nil
}

func compile(b Bundle) (*Snapshot, error) {
	if !identifier.MatchString(b.Audience) || b.Revision == 0 || b.Stable == nil ||
		b.Starts.IsZero() || !b.Expires.After(b.Starts) || b.Expires.Sub(b.Starts) > 24*time.Hour ||
		b.Canary < 0 || b.Canary > 100 || (b.Canary > 0 && b.Candidate == nil) {
		return nil, ErrBad
	}
	p := &Snapshot{revision: b.Revision, starts: b.Starts, expires: b.Expires, canary: b.Canary}
	var err error
	p.stable, err = index(b.Stable)
	if err != nil {
		return nil, err
	}
	if b.Candidate != nil {
		p.next, err = index(b.Candidate)
	}
	return p, err
}

// Sign preserves the original payload, including an explicit empty candidate.
func Sign(raw []byte, key ed25519.PrivateKey) ([]byte, error) {
	var b Bundle
	if Strict(raw, &b) != nil {
		return nil, ErrBad
	}
	if _, err := compile(b); err != nil {
		return nil, err
	}
	out, err := json.Marshal(envelope{raw, ed25519.Sign(key, append([]byte(domain), raw...))})
	if err != nil || len(out) > MaxSize {
		return nil, ErrBad
	}
	return out, nil
}

type Store struct {
	Key      ed25519.PublicKey
	Audience string
	Floor    uint64
	current  atomic.Pointer[Snapshot]
}

// Install never mutates a published map, including during concurrent reloads.
func (s *Store) Install(raw []byte, now time.Time) error {
	var e envelope
	if Strict(raw, &e) != nil || len(s.Key) != ed25519.PublicKeySize ||
		!ed25519.Verify(s.Key, append([]byte(domain), e.Payload...), e.Signature) {
		return ErrTrust
	}
	var b Bundle
	if Strict(e.Payload, &b) != nil || b.Audience != s.Audience {
		return ErrBad
	}
	p, err := compile(b)
	if err != nil {
		return err
	}
	if !p.Live(now) || p.revision < s.Floor {
		return ErrStale
	}
	p.hash = sha256.Sum256(e.Payload)
	for {
		old := s.Load()
		if old != nil && old.hash == p.hash {
			return nil
		}
		if old != nil && old.revision >= p.revision {
			return ErrStale
		}
		if s.current.CompareAndSwap(old, p) {
			return nil
		}
	}
}

func (s *Store) Load() *Snapshot { return s.current.Load() }

func (p *Snapshot) Revision() uint64 {
	if p == nil {
		return 0
	}
	return p.revision
}

func (p *Snapshot) TTL(t time.Time) float64 {
	if p == nil {
		return 0
	}
	return p.expires.Sub(t).Seconds()
}

func (p *Snapshot) Live(t time.Time) bool {
	return p != nil && !t.Before(p.starts) && t.Before(p.expires)
}

type Decision struct {
	Allowed  bool
	Canary   bool
	Diff     bool
	Revision uint64
	Reason   string
}

func (p *Snapshot) Evaluate(r Rule, now time.Time) Decision {
	d := Decision{Revision: p.Revision(), Reason: "stale"}
	if !p.Live(now) {
		return d
	}
	d.Allowed = p.stable[r]
	if p.next != nil {
		d.Diff = d.Allowed != p.next[r]
		h := sha256.Sum256([]byte(r.Subject))
		d.Canary = int(binary.BigEndian.Uint32(h[:4])%100) < p.canary
		if d.Canary {
			d.Allowed = p.next[r]
		}
	}
	d.Reason = "unlisted"
	if d.Allowed {
		d.Reason = "granted"
	}
	return d
}
