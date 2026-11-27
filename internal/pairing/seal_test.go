package pairing

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// Seal then Open round-trips a token to the recipient's X25519 key, with
// the layout the protocol names: ephemeral public key, nonce, ciphertext.
func TestSealThenOpenRoundTrips(t *testing.T) {
	priv, pub, err := GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	blob, err := Seal(pub, []byte("the pair token"))
	if err != nil {
		t.Fatal(err)
	}
	// 32 ephemeral public + 12 nonce + plaintext + 16 GCM tag.
	if len(blob) != 32+12+len("the pair token")+16 {
		t.Fatalf("blob is %d bytes, want %d", len(blob), 32+12+len("the pair token")+16)
	}
	got, err := Open(priv, blob)
	if err != nil || string(got) != "the pair token" {
		t.Fatalf("open: %q %v", got, err)
	}
	// The ephemeral key is not the recipient's key and differs per seal.
	again, err := Seal(pub, []byte("the pair token"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(again, blob) || bytes.Equal(again[:32], blob[:32]) || bytes.Equal(blob[:32], pub) {
		t.Fatal("the ephemeral key or the nonce was reused")
	}
	// An empty plaintext is still sealed and opened.
	empty, err := Seal(pub, nil)
	if err != nil || len(empty) != 32+12+16 {
		t.Fatalf("seal empty: %d %v", len(empty), err)
	}
	if got, err := Open(priv, empty); err != nil || len(got) != 0 {
		t.Fatalf("open empty: %q %v", got, err)
	}
}

// A blob sealed to one key does not open with another: the wrong recipient
// key fails, and so does a blob from which a byte was flipped.
func TestOpenFailsForAWrongKeyAndForATamperedBlob(t *testing.T) {
	priv, pub, err := GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	blob, err := Seal(pub, []byte("secret token"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(other, blob); !errors.Is(err, ErrSealed) {
		t.Fatalf("wrong key: %v", err)
	}
	for _, i := range []int{0, 31, 32, 43, 44, len(blob) - 1} {
		bad := bytes.Clone(blob)
		bad[i] ^= 0x01
		if got, err := Open(priv, bad); err == nil || !errors.Is(err, ErrSealed) {
			t.Fatalf("a flipped byte at %d: %q %v", i, got, err)
		}
	}
	// A blob that is too short to hold the header and the tag is refused.
	for _, n := range []int{0, 31, 44, 59} {
		if _, err := Open(priv, blob[:n]); err == nil {
			t.Fatalf("a %d-byte blob opened", n)
		}
	}
}

// Seal refuses a key that is not an X25519 public key, and Open a private
// key that is not one.
func TestSealAndOpenRefuseKeysOfTheWrongSize(t *testing.T) {
	_, pub, err := GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Seal(pub[:31], []byte("x")); err == nil {
		t.Fatal("a 31-byte recipient key sealed")
	}
	if _, err := Seal(nil, []byte("x")); err == nil {
		t.Fatal("a nil recipient key sealed")
	}
	if len(pub) != 32 {
		t.Fatalf("public key is %d bytes", len(pub))
	}
	if _, err := Open(pub[:31], make([]byte, 60)); err == nil {
		t.Fatal("a 31-byte private key opened")
	}
	// An all-zero recipient key is the low-order point X25519 refuses.
	if _, err := Seal(make([]byte, 32), []byte("x")); err == nil {
		t.Fatal("the low-order point sealed")
	}
}

// NewToken is 32 random bytes as unpadded base64url, with the hash of the
// token string the server keeps; two tokens differ and the hash matches.
func TestNewTokenIsRandomBase64URLWithItsHash(t *testing.T) {
	a, ha, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(a)
	if err != nil || len(raw) != 32 || len(a) != 43 || strings.ContainsAny(a, "=+/") {
		t.Fatalf("token %q: %v %d", a, err, len(raw))
	}
	want := sha256.Sum256([]byte(a))
	if !bytes.Equal(ha[:], want[:]) {
		t.Fatal("the hash is not sha256 of the token string")
	}
	b, _, err := NewToken()
	if err != nil || b == a {
		t.Fatalf("second token %q: %v", b, err)
	}
}
