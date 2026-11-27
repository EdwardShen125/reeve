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
// a silent collision is not a trade worth making. The same goes for a non-zero
// literal that underflows to zero (1e-400): it would hash exactly like 0.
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

// DigestBytes is the 32 raw bytes of sha256(JCS(v)): what a signature covers.
// Hash returns the same digest as the "sha256:<hex>" string a card carries;
// a signature is never made over that string.
func DigestBytes(v any) ([]byte, error) {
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
// cannot hold exactly, and non-integer literals that underflow to zero. It
// also rejects invalid JSON up front.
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
			f, err := x.Float64()
			if err != nil {
				return nil // let the canonicalizer report malformed numbers
			}
			if f == 0 && !isZeroLiteral(s) {
				return fmt.Errorf("wire: %s: number %s underflows to zero in an IEEE 754 double", path, s)
			}
			return nil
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

// isZeroLiteral reports whether a JSON number is written as zero: an optional
// sign, zero digits only, and an optional exponent (0, -0.0, 0e5). 1e-400 is
// not, although a double rounds it to zero.
func isZeroLiteral(s string) bool {
	s = strings.TrimPrefix(s, "-")
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		s = s[:i]
	}
	return strings.Contains(s, "0") && strings.Trim(s, "0.") == ""
}

func unmarshal(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return dec.Decode(v)
}
