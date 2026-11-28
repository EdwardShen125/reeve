package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The vectors in testdata/ were made with the real minisign 0.12 on
// 2026-11-28, with throwaway keys deleted right after; no private key is in
// the repository:
//
//	minisign -G -W -p reeve_test.pub -s throwaway.key
//	minisign -S -W -m manifest.json -x manifest.json.minisig -t "reeve 1.2.3" -s throwaway.key
//	minisign -G -W -p reeve_other.pub -s other.key     (the wrong key; signed nothing)
//	rm throwaway.key other.key
//
// (-W leaves the key unencrypted, which is what makes the generation
// non-interactive; it is the only thing the throwaway keys were for.) The
// format VerifyManifest implements is whatever these files say, read with
// the real tool's verifier as the control: `minisign -V -m manifest.json
// -x manifest.json.minisig -p reeve_test.pub` passes on them.

func testVector(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func vectors(t *testing.T) (manifest, sig, pub []byte) {
	t.Helper()
	return testVector(t, "manifest.json"), testVector(t, "manifest.json.minisig"), testVector(t, "reeve_test.pub")
}

func TestVerifyManifestAcceptsTheRealMinisignVectors(t *testing.T) {
	manifest, sig, pub := vectors(t)
	if err := VerifyManifest(manifest, sig, string(pub)); err != nil {
		t.Fatalf("the real minisign signature was refused: %v", err)
	}
	// The key line alone is what a build pins with -ldflags -X.
	lines := strings.SplitN(string(pub), "\n", 2)
	if len(lines) != 2 {
		t.Fatalf("the vector is not a 2-line .pub file: %q", pub)
	}
	if err := VerifyManifest(manifest, sig, lines[1]); err != nil {
		t.Fatalf("the key line alone was refused: %v", err)
	}
	// Three lines, or a 2-line file without the comment, are neither.
	for _, bad := range []string{string(pub) + "\n", lines[1] + "\n" + lines[1]} {
		if err := VerifyManifest(manifest, sig, bad); err == nil {
			t.Fatalf("a malformed public key was accepted: %q", bad)
		}
	}
}

// Every way the signed bytes, the signature, the trusted comment or the key
// can be wrong, each a verification failure the daemon maps to -32011.
func TestVerifyManifestRefusesTampering(t *testing.T) {
	manifest, sig, pub := vectors(t)
	editedManifest := bytes.Clone(manifest)
	editedManifest[10] ^= 1

	editedSig := editSigLine(t, sig, func(line []byte) []byte {
		line[20] ^= 0x80 // a byte of the signature itself, past "ED" and the key id
		return line
	})
	editedComment := bytes.Replace(sig, []byte("trusted comment: reeve 1.2.3"), []byte("trusted comment: reeve 9.9.9"), 1)
	if bytes.Equal(editedComment, sig) {
		t.Fatal("the trusted comment was not edited")
	}
	lines := bytes.Split(sig, []byte("\n"))
	global := lines[3]
	lines[3] = []byte(base64.StdEncoding.EncodeToString(make([]byte, 64)))
	badGlobal := bytes.Join(lines, []byte("\n"))
	lines[3] = global

	cases := []struct {
		name          string
		manifest, sig []byte
		pub           string
		want          string
	}{
		{"edited manifest", editedManifest, sig, string(pub), "signature"},
		{"edited signature", manifest, editedSig, string(pub), "signature"},
		{"edited trusted comment", manifest, editedComment, string(pub), "trusted comment"},
		{"garbage global signature", manifest, badGlobal, string(pub), "trusted comment"},
		{"wrong key", manifest, sig, string(testVector(t, "reeve_other.pub")), "signature"},
		{"three lines", manifest, append(bytes.Join(lines[:3], []byte("\n")), '\n'), string(pub), "lines"},
		{"five lines", manifest, append(bytes.Clone(sig), []byte("untrusted comment: more\n")...), string(pub), "lines"},
		{"no untrusted comment line", manifest, bytes.Replace(sig, lines[0], []byte("comment: x"), 1), string(pub), "untrusted comment"},
		{"no trusted comment prefix", manifest, bytes.Replace(sig, []byte("trusted comment: "), []byte("comment: "), 1), string(pub), "trusted comment"},
		{"not base64", manifest, bytes.Replace(sig, lines[1], []byte("!!!"), 1), string(pub), "base64"},
		{"signature line too short", manifest, bytes.Replace(sig, lines[1], []byte(base64.StdEncoding.EncodeToString(make([]byte, 73))), 1), string(pub), "bytes"},
		{"public key of one line that is not the key line", manifest, sig, string(pub[:54]), "base64"},
		{"public key not base64", manifest, sig, "untrusted comment: x\n???\n", "base64"},
		{"public key of the wrong length", manifest, sig, "untrusted comment: x\n" + base64.StdEncoding.EncodeToString(make([]byte, 41)) + "\n", "bytes"},
		{"public key of another algorithm", manifest, sig, "untrusted comment: x\n" + base64.StdEncoding.EncodeToString(append([]byte("XX"), make([]byte, 40)...)) + "\n", "algorithm"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := VerifyManifest(c.manifest, c.sig, c.pub)
			if !errors.Is(err, ErrVerify) {
				t.Fatalf("err = %v, want ErrVerify", err)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want it to name %q", err, c.want)
			}
		})
	}
}

func TestVerifyManifestWithoutAKeyIsErrNoKey(t *testing.T) {
	manifest, sig, _ := vectors(t)
	err := VerifyManifest(manifest, sig, "")
	if !errors.Is(err, ErrNoKey) {
		t.Fatalf("err = %v, want ErrNoKey", err)
	}
	if errors.Is(err, ErrVerify) {
		t.Errorf("ErrNoKey must not also be a verification failure: %v", err)
	}
}

// editSigLine decodes the signature line (the second), lets f edit the
// decoded bytes and re-encodes it; the rest of the file is untouched.
func editSigLine(t *testing.T, sig []byte, f func([]byte) []byte) []byte {
	t.Helper()
	lines := bytes.Split(sig, []byte("\n"))
	raw, err := base64.StdEncoding.DecodeString(string(lines[1]))
	if err != nil {
		t.Fatal(err)
	}
	if f != nil {
		raw = f(raw)
	}
	lines[1] = []byte(base64.StdEncoding.EncodeToString(raw))
	return bytes.Join(lines, []byte("\n"))
}

// A signature made in this test, under a key this test generates, is the one
// way to hold every check valid except one: a real second key fails the
// signature as well as the key id, so it proves nothing about the key id.
func craftKey(t *testing.T) (pubText []byte, priv ed25519.PrivateKey, keyID [8]byte) {
	t.Helper()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(keyID[:]); err != nil {
		t.Fatal(err)
	}
	return encodePub(pub, keyID), private, keyID
}

// encodePub spells a key the way testdata/reeve_test.pub does: the comment
// line, then base64("Ed" + keyid + key).
func encodePub(pub ed25519.PublicKey, keyID [8]byte) []byte {
	b := append([]byte("Ed"), keyID[:]...)
	b = append(b, pub...)
	return []byte("untrusted comment: minisign public key\n" + base64.StdEncoding.EncodeToString(b) + "\n")
}

// encodeSig spells a legacy-mode signature the way minisign -l does (the
// crafted vectors sign the raw bytes, so they need no hash): the untrusted
// comment, base64("Ed" + keyid + sig), the trusted comment, and the global
// signature over the 64-byte signature plus the comment text.
func encodeSig(priv ed25519.PrivateKey, keyID [8]byte, trustedComment string, msg []byte) []byte {
	sig := ed25519.Sign(priv, msg)
	line := append([]byte("Ed"), keyID[:]...)
	line = append(line, sig...)
	global := ed25519.Sign(priv, append(sig, trustedComment...))
	var b strings.Builder
	b.WriteString("untrusted comment: signature from minisign secret key\n")
	b.WriteString(base64.StdEncoding.EncodeToString(line))
	b.WriteString("\ntrusted comment: " + trustedComment + "\n")
	b.WriteString(base64.StdEncoding.EncodeToString(global))
	b.WriteString("\n")
	return []byte(b.String())
}

func TestVerifyManifestAcceptsACraftedSignature(t *testing.T) {
	manifest, _, _ := vectors(t)
	pubText, priv, keyID := craftKey(t)
	sig := encodeSig(priv, keyID, "reeve 1.2.3", manifest)
	// The control leg: the crafted spelling is the real one, or the next
	// test proves nothing about the key id.
	if err := VerifyManifest(manifest, sig, string(pubText)); err != nil {
		t.Fatalf("a signature of this format was refused: %v", err)
	}
}

func TestVerifyManifestRefusesAWrongKeyID(t *testing.T) {
	manifest, _, _ := vectors(t)
	pubText, priv, keyID := craftKey(t)
	var other [8]byte
	for i := range keyID {
		other[i] = keyID[i] ^ 0xff // another id: the signatures stay valid under the key
	}
	sig := encodeSig(priv, other, "reeve 1.2.3", manifest)
	err := VerifyManifest(manifest, sig, string(pubText))
	if !errors.Is(err, ErrVerify) {
		t.Fatalf("a signature under another key id was accepted: %v", err)
	}
	if !strings.Contains(err.Error(), "key id") {
		t.Errorf("err = %v, want it to name the key id", err)
	}
}

func TestVerifyManifestRefusesASkippedGlobalSignature(t *testing.T) {
	manifest, _, _ := vectors(t)
	pubText, priv, keyID := craftKey(t)
	sig := encodeSig(priv, keyID, "reeve 1.2.3", manifest)
	// The signature over the manifest stays; only the global signature is
	// garbage, as a forged trusted comment would leave it.
	lines := bytes.Split(sig, []byte("\n"))
	lines[3] = []byte(base64.StdEncoding.EncodeToString(make([]byte, 64)))
	err := VerifyManifest(manifest, bytes.Join(lines, []byte("\n")), string(pubText))
	if !errors.Is(err, ErrVerify) {
		t.Fatalf("a signature without a valid global signature was accepted: %v", err)
	}
}
