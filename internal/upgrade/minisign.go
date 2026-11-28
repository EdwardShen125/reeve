package upgrade

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// ReleaseKey is the project's release key: the contents of the minisign
// public key file (two lines, the comment and base64("Ed"+keyid+key)). It
// is empty until the owner generates and pins one; a daemon with it empty
// and no UpgradeKey option answers -32011 ErrNoKey.
var ReleaseKey string

// The minisign file format as the real tool writes it (0.12, src/minisign.h
// and minisign.c): a public key is "Ed" + an 8-byte key id + the 32-byte
// key; a signature is "ED" + the key id + a 64-byte signature, which is
// ed25519 over BLAKE2b-512 of the file (the default, prehashed mode;
// "Ed" is the legacy mode, a signature over the file itself, which `minisign
// -l` writes and `-V` accepts unless -H). The .minisig then carries the
// trusted comment and a global signature over the 64-byte signature plus
// the comment text, so a forged comment fails on its own.
const (
	minisignPubLen    = 2 + 8 + ed25519.PublicKeySize
	minisignSigLen    = 2 + 8 + ed25519.SignatureSize
	minisignGlobalLen = ed25519.SignatureSize
	untrustedPrefix   = "untrusted comment: "
	trustedPrefix     = "trusted comment: "
)

// VerifyManifest checks that minisig is minisign's signature of exactly
// manifest under publicKey, the contents of a .pub file; an empty publicKey
// is ErrNoKey. Every other failure is ErrVerify: a malformed key or
// signature file, a key id that differs, a signature that does not verify,
// a trusted comment the global signature does not cover.
func VerifyManifest(manifest, minisig []byte, publicKey string) error {
	if publicKey == "" {
		return ErrNoKey
	}
	keyID, key, err := parsePublicKey(publicKey)
	if err != nil {
		return fmt.Errorf("%w: release key: %w", ErrVerify, err)
	}
	lines := splitLines(minisig)
	if len(lines) != 4 {
		return fmt.Errorf("%w: a signature file has 4 lines, this one has %d", ErrVerify, len(lines))
	}
	if !strings.HasPrefix(lines[0], untrustedPrefix) {
		return fmt.Errorf("%w: a signature file starts with %q", ErrVerify, untrustedPrefix)
	}
	raw, err := base64.StdEncoding.DecodeString(lines[1])
	if err != nil {
		return fmt.Errorf("%w: the signature line is not base64: %w", ErrVerify, err)
	}
	if len(raw) != minisignSigLen {
		return fmt.Errorf("%w: the signature line decodes to %d bytes, want %d", ErrVerify, len(raw), minisignSigLen)
	}
	alg, sigID, sig := raw[:2], raw[2:10], raw[10:]
	signed := manifest
	switch string(alg) {
	case "ED":
		sum := blake2b512(manifest)
		signed = sum[:]
	case "Ed":
	default:
		return fmt.Errorf("%w: the signature's algorithm is %q, want \"ED\" or \"Ed\"", ErrVerify, alg)
	}
	if string(sigID) != string(keyID[:]) {
		return fmt.Errorf("%w: the signature's key id %x is not the release key's %x", ErrVerify, sigID, keyID)
	}
	if !ed25519.Verify(key, signed, sig) {
		return fmt.Errorf("%w: the manifest signature does not verify under the release key", ErrVerify)
	}
	comment, err := trustedComment(lines[2])
	if err != nil {
		return fmt.Errorf("%w: %w", ErrVerify, err)
	}
	global, err := base64.StdEncoding.DecodeString(lines[3])
	if err != nil {
		return fmt.Errorf("%w: the global signature is not base64: %w", ErrVerify, err)
	}
	if len(global) != minisignGlobalLen {
		return fmt.Errorf("%w: the global signature decodes to %d bytes, want %d", ErrVerify, len(global), minisignGlobalLen)
	}
	if !ed25519.Verify(key, append(sig, comment...), global) {
		return fmt.Errorf("%w: the trusted comment's signature does not verify under the release key", ErrVerify)
	}
	return nil
}

// trustedComment is the text of the trusted comment line, the way minisign
// reads it: after the prefix, without the newline it ended with, and with
// no other control character (minisign refuses an unprintable comment, and
// a daemon may log this text).
func trustedComment(line string) (string, error) {
	if !strings.HasPrefix(line, trustedPrefix) {
		return "", fmt.Errorf("the third line of a signature file starts with %q", trustedPrefix)
	}
	comment := strings.TrimSuffix(line[len(trustedPrefix):], "\r")
	for _, r := range comment {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("the trusted comment holds an unprintable character")
		}
	}
	return comment, nil
}

// parsePublicKey reads a .pub file: the untrusted comment line and the
// base64 of "Ed", the key id and the key.
func parsePublicKey(publicKey string) (keyID [8]byte, key ed25519.PublicKey, err error) {
	lines := splitLines([]byte(publicKey))
	// Two forms: the .pub file (an untrusted comment line, then the key
	// line), or the key line alone, which is what -ldflags -X can pin.
	keyLine := 1
	if len(lines) == 1 {
		keyLine = 0
	} else if len(lines) != 2 || !strings.HasPrefix(lines[0], untrustedPrefix) {
		return keyID, nil, fmt.Errorf("a public key is its key line alone or a 2-line .pub file, this one has %d line(s)", len(lines))
	}
	raw, err := base64.StdEncoding.DecodeString(lines[keyLine])
	if err != nil {
		return keyID, nil, fmt.Errorf("the key line is not base64: %w", err)
	}
	if len(raw) != minisignPubLen {
		return keyID, nil, fmt.Errorf("the key line decodes to %d bytes, want %d", len(raw), minisignPubLen)
	}
	if raw[0] != 'E' || raw[1] != 'd' {
		return keyID, nil, fmt.Errorf("the algorithm is %q, want \"Ed\"", raw[:2])
	}
	copy(keyID[:], raw[2:10])
	return keyID, ed25519.PublicKey(raw[10:]), nil
}

// splitLines is the line structure of a minisign file: split on "\n", with
// the empty piece a final newline leaves dropped; blank lines elsewhere
// stay and make the count wrong.
func splitLines(b []byte) []string {
	s := strings.TrimSuffix(string(b), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}
