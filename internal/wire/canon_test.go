package wire

import (
	"regexp"
	"testing"
	"time"
)

func TestHashFormat(t *testing.T) {
	h, err := Hash(map[string]any{"b": 1, "a": "x"})
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^sha256:[0-9a-f]{64}$`).MatchString(h) {
		t.Fatalf("bad hash %q", h)
	}
}

// The same value hashed as a struct and as a decoded tree must agree:
// that is the whole point of canonicalization.
func TestHashStructEqualsTree(t *testing.T) {
	type point struct {
		A int    `json:"a"`
		B string `json:"b"`
	}
	viaStruct, err := Hash(point{A: 1, B: "x"})
	if err != nil {
		t.Fatal(err)
	}
	tree, err := CanonicalJSON([]byte(`{"b":"x","a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if viaTree := HashBytes(tree); viaTree != viaStruct {
		t.Fatalf("struct %s != tree %s", viaStruct, viaTree)
	}
}

// jcs works in float64, so an integer beyond 2^53 would silently collide with
// its neighbour. Canonical must refuse it rather than hash the wrong value.
func TestCanonicalJSONRejectsUnrepresentableIntegers(t *testing.T) {
	if _, err := CanonicalJSON([]byte(`{"n":9007199254740993}`)); err == nil {
		t.Fatal("2^53+1 was hashed as 2^53")
	}
	for _, ok := range []string{`{"n":9007199254740992}`, `{"n":-9007199254740992}`, `{"n":1.5}`, `{"n":1e30}`} {
		if _, err := CanonicalJSON([]byte(ok)); err != nil {
			t.Errorf("%s rejected: %v", ok, err)
		}
	}
	out, err := CanonicalJSON([]byte(`{"m":1.0,"o":-0}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"m":1,"o":0}`; string(out) != want {
		t.Fatalf("got %s want %s", out, want)
	}
}

// jcs works in float64, so a non-zero literal that underflows to zero (1e-400)
// would hash exactly like 0 while claiming to be something else. Canonical
// must refuse it; a literal that is written as zero is fine however spelled.
func TestCanonicalJSONRejectsUnderflowToZero(t *testing.T) {
	for _, bad := range []string{`{"a":1e-400}`, `{"a":1e-324}`, `{"a":-1e-400}`, `{"a":1.5e-324}`, `{"a":{"b":[0.1e-400]}}`, `[2e-400]`} {
		if _, err := CanonicalJSON([]byte(bad)); err == nil {
			t.Errorf("%s underflows to zero and was accepted", bad)
		}
	}
	for _, ok := range []string{`{"a":0}`, `{"a":-0.0}`, `{"a":0.0}`, `{"a":0e5}`, `{"a":-0e-5}`, `{"a":0.000}`, `{"a":5e-324}`, `{"a":1e-323}`} {
		if _, err := CanonicalJSON([]byte(ok)); err != nil {
			t.Errorf("%s rejected: %v", ok, err)
		}
	}
}

// Vectors from RFC 8785 Appendix B (the ones with unambiguous output).
func TestRFC8785Vectors(t *testing.T) {
	cases := map[string]string{
		`{ "numbers" : [ 333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001 ] }`:                                  `{"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27]}`,
		`{ "literals" : [null, true, false] }`:                                                                                     `{"literals":[null,true,false]}`,
		`{"€":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","😀":"Emoji: Grinning Face"}`: "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"€\":\"Euro Sign\",\"😀\":\"Emoji: Grinning Face\",\"דּ\":\"Hebrew Letter Dalet With Dagesh\"}",
	}
	for in, want := range cases {
		out, err := CanonicalJSON([]byte(in))
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if string(out) != want {
			t.Errorf("%s\n got %s\nwant %s", in, out, want)
		}
	}
}

func TestCardDigestIgnoresSig(t *testing.T) {
	c := Card{Schema: "reeve.card/v1", NodeID: "ed19:aa", Name: "m", OS: "darwin", Arch: "arm64", Shell: "zsh", ProbedAt: time.Unix(0, 0).UTC()}
	d1, err := c.Digest()
	if err != nil {
		t.Fatal(err)
	}
	c.Sig = &Signature{Alg: "Ed25519", KeyID: "ed19:aa", Value: "x"}
	d2, err := c.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if d1 != d2 {
		t.Fatal("signature changed the digest")
	}
	c.Name = "n"
	d3, _ := c.Digest()
	if d3 == d1 {
		t.Fatal("name change did not change the digest")
	}
}

func TestPlanDigestIgnoresIDAndHash(t *testing.T) {
	p := Plan{Op: "exec", Target: "win11-pro", Exec: &ExecPlan{Cmd: "dotnet test", Cwd: "home://src/api"}}
	d1, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	p.PlanID, p.Hash = "p-1", "sha256:old"
	d2, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if d1 != d2 {
		t.Fatal("planId or hash leaked into the digest")
	}
	p.Exec.Cmd = "dotnet build"
	if d3, _ := p.Digest(); d3 == d1 {
		t.Fatal("cmd change did not change the digest")
	}
}

func FuzzCanonicalIdempotent(f *testing.F) {
	f.Add([]byte(`{"a":1,"b":[true,null,"x"]}`))
	f.Add([]byte(`{"z":1e30,"y":{"k":"😀"}}`))
	f.Add([]byte(`[1,2,{"n":9007199254740993}]`))
	f.Fuzz(func(t *testing.T, in []byte) {
		once, err := CanonicalJSON(in)
		if err != nil {
			return // invalid JSON input: nothing to assert
		}
		twice, err := CanonicalJSON(once)
		if err != nil {
			t.Fatalf("canonical output not parseable: %v", err)
		}
		if string(once) != string(twice) {
			t.Fatalf("not idempotent:\n%s\n%s", once, twice)
		}
	})
}
