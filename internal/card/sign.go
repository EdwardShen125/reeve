package card

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// Tier is how much of a card a caller may see (PROTOCOL §5, §8.8).
type Tier int

const (
	// TierStranger: no pairing and no recognized network identity. An unsigned
	// projection with name, os and a collapsed presence state, nothing else.
	TierStranger Tier = iota
	// TierPrincipal: paired or recognized. The signed card without profile,
	// model and endpoint.
	TierPrincipal
	// TierOwner: the signed card with everything.
	TierOwner
)

// TierFor maps a resolved principal to its tier.
func TierFor(p wire.Principal) Tier {
	if p.Owner {
		return TierOwner
	}
	return TierPrincipal
}

// Sign sets sig = Ed25519(nodeKey, sha256(JCS(card without sig and stale))).
// keyId is the node id, which is the first 8 bytes of the public key.
func Sign(c wire.Card, key ed25519.PrivateKey) (wire.Card, error) {
	c.Sig, c.Stale = nil, false
	sum, err := wire.Digest(c)
	if err != nil {
		return wire.Card{}, fmt.Errorf("card: sign: %w", err)
	}
	c.Sig = &wire.Signature{Alg: "Ed25519", KeyID: c.NodeID, Value: base64.StdEncoding.EncodeToString(ed25519.Sign(key, sum))}
	return c, nil
}

// Verify checks the signature against pub and that keyId names the node.
func Verify(c wire.Card, pub ed25519.PublicKey) error {
	if c.Sig == nil {
		return errors.New("card: unsigned")
	}
	if c.Sig.Alg != "Ed25519" {
		return fmt.Errorf("card: unsupported signature alg %q", c.Sig.Alg)
	}
	if c.Sig.KeyID != c.NodeID {
		return errors.New("card: keyId is not the node id")
	}
	raw, err := base64.StdEncoding.DecodeString(c.Sig.Value)
	if err != nil || len(raw) != ed25519.SignatureSize {
		return errors.New("card: malformed signature")
	}
	c.Sig, c.Stale = nil, false
	sum, err := wire.Digest(c)
	if err != nil {
		return fmt.Errorf("card: verify: %w", err)
	}
	if !ed25519.Verify(pub, sum, raw) {
		return errors.New("card: signature does not verify")
	}
	return nil
}

// WithStale returns a copy carrying the stale hint. It never touches the
// signature: stale is outside it.
func WithStale(c wire.Card, stale bool) wire.Card {
	c.Stale = stale
	return c
}

// Project returns the card as seen from a tier. The principal tier is
// re-signed with key when the input is signed; the stranger tier is always
// unsigned and carries facts only.
func Project(c wire.Card, tier Tier, key ed25519.PrivateKey) wire.Card {
	switch tier {
	case TierOwner:
		return c
	case TierPrincipal:
		c.Capabilities = append([]wire.Capability(nil), c.Capabilities...)
		c.Agents = append([]wire.AgentInfo(nil), c.Agents...)
		for i := range c.Capabilities {
			c.Capabilities[i].Profile, c.Capabilities[i].Model, c.Capabilities[i].Endpoint = "", "", ""
		}
		for i := range c.Agents {
			c.Agents[i].Profile, c.Agents[i].Model, c.Agents[i].Endpoint = "", "", ""
		}
		if c.Sig != nil {
			c.Sig = nil
			if key != nil {
				if signed, err := Sign(c, key); err == nil {
					c = signed
				}
			}
		}
		return c
	default:
		state := "unavailable"
		if c.Presence.State == "active" {
			state = "busy"
		}
		return wire.Card{
			Schema:   wire.CardSchema,
			NodeID:   c.NodeID,
			Name:     c.Name,
			OS:       c.OS,
			Presence: wire.Presence{State: state},
			Trimmed:  true,
		}
	}
}
