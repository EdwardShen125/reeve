package card

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

func key(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func rich() wire.Card {
	c := Build(BuildInput{NodeID: "ed19:9c1a7f04", Name: "win11-pro", Facts: facts, DelegateAllow: []string{"codex"}, TransferMaxBytes: 10 << 30, Now: time.Unix(0, 0).UTC()})
	c.Agents[0].Profile, c.Agents[0].Model, c.Agents[0].Endpoint = "gateway", "gpt-6.1-sol", "llm.internal"
	c.Capabilities[2].Profile, c.Capabilities[2].Model, c.Capabilities[2].Endpoint = "gateway", "gpt-6.1-sol", "llm.internal"
	return c
}

func TestSignAndVerify(t *testing.T) {
	pub, priv := key(t)
	signed, err := Sign(rich(), priv)
	if err != nil {
		t.Fatal(err)
	}
	if signed.Sig == nil || signed.Sig.Alg != "Ed25519" || signed.Sig.KeyID != "ed19:9c1a7f04" {
		t.Fatalf("sig %+v", signed.Sig)
	}
	if raw, err := base64.StdEncoding.DecodeString(signed.Sig.Value); err != nil || len(raw) != ed25519.SignatureSize {
		t.Fatalf("signature is not 64 bytes: %v", err)
	}
	if err := Verify(signed, pub); err != nil {
		t.Fatalf("a freshly signed card did not verify: %v", err)
	}
	tampered := signed
	tampered.Name = "evil"
	if err := Verify(tampered, pub); err == nil {
		t.Error("a renamed card verified")
	}
	tampered = signed
	tampered.Trimmed = true
	if err := Verify(tampered, pub); err == nil {
		t.Error("a relabelled trimmed flag verified")
	}
	tampered = signed
	tampered.Agents[0].Auth = "ok"
	if err := Verify(tampered, pub); err == nil {
		t.Error("an upgraded auth state verified")
	}
	otherPub, _ := key(t)
	if err := Verify(signed, otherPub); err == nil {
		t.Error("another node's key verified")
	}
	unsigned := signed
	unsigned.Sig = nil
	if err := Verify(unsigned, pub); err == nil {
		t.Error("an unsigned card verified")
	}
	mislabelled := signed
	mislabelled.Sig = &wire.Signature{Alg: "Ed25519", KeyID: "ed19:0000000000000000", Value: signed.Sig.Value}
	if err := Verify(mislabelled, pub); err == nil {
		t.Error("a keyId that is not the node id verified")
	}
}

// stale is a server-side hint set after signing, so it lives outside the
// signature; flipping it must never break verification.
func TestStaleIsOutsideTheSignature(t *testing.T) {
	pub, priv := key(t)
	signed, _ := Sign(rich(), priv)
	stale := WithStale(signed, true)
	if !stale.Stale {
		t.Fatal("WithStale did not set the flag")
	}
	if err := Verify(stale, pub); err != nil {
		t.Fatalf("stale card no longer verifies: %v", err)
	}
	d1, _ := signed.Digest()
	if d2, _ := stale.Digest(); d1 != d2 {
		t.Fatal("stale changed the digest")
	}
	if signed.Stale {
		t.Fatal("WithStale mutated its input")
	}
}

func TestProjectStrangerSeesFactsOnly(t *testing.T) {
	c := rich()
	s := Project(c, TierStranger, nil)
	if !s.Trimmed || s.Sig != nil {
		t.Fatalf("stranger projection is not unsigned and trimmed: %+v", s.Sig)
	}
	if s.Schema != wire.CardSchema || s.NodeID != c.NodeID || s.Name != "win11-pro" || s.OS != "windows" {
		t.Errorf("stranger projection identity %+v", s)
	}
	if s.Presence.State != "unavailable" {
		t.Errorf("unknown presence must collapse to unavailable, got %q", s.Presence.State)
	}
	if s.Arch != "" || s.Shell != "" || s.CPU.Cores != 0 || s.MemGiB != 0 || len(s.GPUs) != 0 || len(s.Capabilities) != 0 ||
		len(s.Toolchains) != 0 || len(s.Agents) != 0 || s.Load.CPU1m != 0 || s.Link.Kind != "" || s.Policy.Exec || !s.ProbedAt.IsZero() || !s.ExpiresAt.IsZero() || s.Stale {
		t.Errorf("stranger projection leaks facts: %+v", s)
	}
	busy := c
	busy.Presence.State = "active"
	if got := Project(busy, TierStranger, nil).Presence.State; got != "busy" {
		t.Errorf("active presence must collapse to busy, got %q", got)
	}
}

func TestProjectPrincipalSeesNoProfilesAndIsResigned(t *testing.T) {
	pub, priv := key(t)
	signed, _ := Sign(rich(), priv)
	p := Project(signed, TierPrincipal, priv)
	if p.Trimmed || p.Sig == nil {
		t.Fatalf("principal projection lost its signature: %+v", p.Sig)
	}
	if p.Agents[0].Profile != "" || p.Agents[0].Model != "" || p.Agents[0].Endpoint != "" {
		t.Errorf("principal sees profile fields: %+v", p.Agents[0])
	}
	for _, cap := range p.Capabilities {
		if cap.Profile != "" || cap.Model != "" || cap.Endpoint != "" {
			t.Errorf("principal sees capability profile fields: %+v", cap)
		}
	}
	if len(p.Toolchains) != 1 || p.Policy.TransferMaxBytes != 10<<30 {
		t.Errorf("principal projection dropped facts it is allowed to see: %+v", p)
	}
	if err := Verify(p, pub); err != nil {
		t.Fatalf("principal projection does not verify: %v", err)
	}
	if p.Sig.Value == signed.Sig.Value {
		t.Fatal("principal projection reuses the owner signature")
	}
	if err := Verify(Project(signed, TierOwner, priv), pub); err != nil {
		t.Fatalf("owner projection changed the card: %v", err)
	}
}

func TestTierFor(t *testing.T) {
	if TierFor(wire.Principal{Owner: true}) != TierOwner || TierFor(wire.Principal{Owner: false}) != TierPrincipal {
		t.Fatal("tier mapping")
	}
}
