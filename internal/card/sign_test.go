package card

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"maps"
	"slices"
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

// clone deep-copies every map and slice a tamper case could write through.
func clone(c wire.Card) wire.Card {
	c.Agents = slices.Clone(c.Agents)
	c.Capabilities = slices.Clone(c.Capabilities)
	c.GPUs = slices.Clone(c.GPUs)
	c.Toolchains = maps.Clone(c.Toolchains)
	c.Policy.Delegate = slices.Clone(c.Policy.Delegate)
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
	cases := []struct {
		name   string
		tamper func(c *wire.Card)
	}{
		{"a renamed card", func(c *wire.Card) { c.Name = "evil" }},
		{"a relabelled trimmed flag", func(c *wire.Card) { c.Trimmed = true }},
		{"an upgraded auth state", func(c *wire.Card) { c.Agents[0].Auth = "ok" }},
		{"an upgraded capability status", func(c *wire.Card) { c.Capabilities[2].Status = "ok" }},
		{"an added agent", func(c *wire.Card) { c.Agents = append(c.Agents, wire.AgentInfo{Name: "claude", Auth: "ok"}) }},
	}
	for _, tc := range cases {
		tampered := clone(signed)
		tc.tamper(&tampered)
		if err := Verify(tampered, pub); err == nil {
			t.Errorf("%s verified", tc.name)
		}
	}
	// Every case worked on a copy; the signed card itself must be intact.
	if err := Verify(signed, pub); err != nil {
		t.Fatalf("a tamper case wrote through to the signed card: %v", err)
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

// PROTOCOL section 5: a stranger gets schema, nodeId, name, os, a collapsed
// presence.state and trimmed:true, nothing else, and never a signature. The
// key set is checked on the marshalled bytes so no extra field can ride along.
func TestProjectStrangerSeesFactsOnly(t *testing.T) {
	c := rich()
	s := StrangerView(c)
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"schema":"reeve.card/v1","nodeId":"ed19:9c1a7f04","name":"win11-pro","os":"windows","presence":{"state":"unavailable"},"trimmed":true}`
	if string(b) != want {
		t.Fatalf("stranger projection\n got %s\nwant %s", b, want)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(b, &keys); err != nil {
		t.Fatal(err)
	}
	got := slices.Sorted(maps.Keys(keys))
	if want := []string{"name", "nodeId", "os", "presence", "schema", "trimmed"}; !slices.Equal(got, want) {
		t.Fatalf("key set %v want %v", got, want)
	}
	if string(keys["trimmed"]) != "true" {
		t.Fatalf("trimmed is %s", keys["trimmed"])
	}
	busy := c
	busy.Presence.State = "active"
	if got := StrangerView(busy).Presence.State; got != "busy" {
		t.Errorf("active presence must collapse to busy, got %q", got)
	}
}

// The principal projection is a copy: writing through its map or slices must
// not reach the owner card it was made from.
func TestProjectPrincipalOwnsItsMapAndSlices(t *testing.T) {
	owner := rich()
	owner.GPUs = []wire.GPU{{Name: "RTX 4090", VRAMGiB: 24}}
	p := Project(owner, TierPrincipal, nil)
	p.Toolchains["dotnet"] = "0.0.0"
	p.Policy.Delegate[0] = "evil"
	p.GPUs[0].Name = "evil"
	if owner.Toolchains["dotnet"] != "9.0.3" || owner.Policy.Delegate[0] != "codex" || owner.GPUs[0].Name != "RTX 4090" {
		t.Fatalf("projection writes reached the owner card: dotnet=%q delegate=%q gpu=%+v", owner.Toolchains["dotnet"], owner.Policy.Delegate[0], owner.GPUs[0])
	}
}

// Project knows two tiers. Anything else, TierStranger included, gets the
// principal projection: the stranger view is a TrimmedCard, not a Card, and
// the principal projection is the safe one to fall back to.
func TestProjectUnknownTierIsThePrincipalTier(t *testing.T) {
	for _, tier := range []Tier{TierStranger, Tier(7)} {
		p := Project(rich(), tier, nil)
		if p.Trimmed || p.Agents[0].Profile != "" || p.Toolchains["dotnet"] != "9.0.3" {
			t.Errorf("tier %d: got a projection that is neither owner nor principal: %+v", tier, p)
		}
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

func TestOwnerBitSelectsTheTier(t *testing.T) {
	if TierFor(wire.Principal{Owner: true}) != TierOwner || TierFor(wire.Principal{Owner: false}) != TierPrincipal {
		t.Fatal("tier mapping")
	}
}
