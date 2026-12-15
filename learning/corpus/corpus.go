// Package corpus holds the versioned request values the replay harness injects into a candidate's
// target (ADR-0013): a legitimate corpus (false-positive evaluation) and an attack corpus (what an
// exclusion would stop blocking).
package corpus

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// Value is one corpus entry.
type Value struct {
	ID     string `json:"id"`
	Family string `json:"family,omitempty"`
	Value  string `json:"value"`
}

// Corpus is one versioned set.
type Corpus struct {
	Version string  `json:"version"`
	Values  []Value `json:"values"`
	SHA256  string  `json:"-"` // of the file, part of the replay inputs digest
}

//go:embed legit.json
var legitJSON []byte

//go:embed attacks.json
var attacksJSON []byte

func load(b []byte) (Corpus, error) {
	var c Corpus
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("corpus: %w", err)
	}
	seen := map[string]bool{}
	for _, v := range c.Values {
		if v.ID == "" || v.Value == "" || seen[v.ID] {
			return c, fmt.Errorf("corpus %s: empty or duplicate entry %q", c.Version, v.ID)
		}
		seen[v.ID] = true
	}
	sum := sha256.Sum256(b)
	c.SHA256 = hex.EncodeToString(sum[:])
	return c, nil
}

// Legit returns the legitimate corpus.
func Legit() (Corpus, error) { return load(legitJSON) }

// Attacks returns the attack corpus.
func Attacks() (Corpus, error) { return load(attacksJSON) }
