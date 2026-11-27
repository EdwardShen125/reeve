package wire

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"

	"github.com/gowebpki/jcs"
)

// Canonical returns the RFC 8785 canonical form of v. Every hash input in reeve
// comes through here or CanonicalJSON; nothing else may produce hash bytes.
//
// RFC 8785 defines a JSON number as an IEEE 754 double. Integers that are not
// exactly representable as one (beyond 2^53) are rejected instead of being
// rounded into a neighbour's hash. Reaches nothing in reeve's data model, but
// a silent collision is not a trade worth making.
func Canonical(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("wire: marshal: %w", err)
	}
	return CanonicalJSON(raw)
}

// CanonicalJSON canonicalizes JSON text.
func CanonicalJSON(raw []byte) ([]byte, error) {
	if err := checkIntegers(raw); err != nil {
		return nil, err
	}
	out, err := jcs.Transform(raw)
	if err != nil {
		return nil, fmt.Errorf("wire: canonicalize: %w", err)
	}
	return out, nil
}

// Hash is sha256(JCS(v)), the only hash recipe in reeve.
func Hash(v any) (string, error) {
	b, err := Canonical(v)
	if err != nil {
		return "", err
	}
	return HashBytes(b), nil
}

// Digest is the 32 raw bytes of sha256(JCS(v)): what a signature covers.
func Digest(v any) ([]byte, error) {
	b, err := Canonical(v)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	return sum[:], nil
}

// HashBytes is sha256 over already-canonical bytes.
func HashBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// checkIntegers parses raw with json.Number and refuses integers a double
// cannot hold exactly. It also rejects invalid JSON up front.
func checkIntegers(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return fmt.Errorf("wire: decode: %w", err)
	}
	return checkIntegersIn("", v)
}

func checkIntegersIn(path string, v any) error {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if err := checkIntegersIn(path+"."+k, e); err != nil {
				return err
			}
		}
	case []any:
		for i, e := range x {
			if err := checkIntegersIn(fmt.Sprintf("%s[%d]", path, i), e); err != nil {
				return err
			}
		}
	case json.Number:
		s := x.String()
		if strings.ContainsAny(s, ".eE") {
			return nil // already a double by spelling
		}
		i, ok := new(big.Int).SetString(s, 10)
		if !ok {
			return nil // let the canonicalizer report malformed numbers
		}
		if _, acc := new(big.Float).SetInt(i).Float64(); acc != big.Exact {
			return fmt.Errorf("wire: %s: integer %s is not exactly representable as an IEEE 754 double", path, s)
		}
	}
	return nil
}

func unmarshal(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return dec.Decode(v)
}
