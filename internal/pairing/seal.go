// Package pairing is the device layer of a daemon's pairings (PROTOCOL
// section 8.8): the sealed token delivery, the RFC 9421 request signature
// a paired principal presents on every call, and the pending requests the
// owner approves. It is crypto, storage and verification only; the daemon
// wires it into reeve.pair.request / poll and the resolvers.
//
// Standard library only for the crypto, as the protocol asks, except the
// RFC 9421 signature base, which is httpsig-go's.
package pairing

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
)

// Blob layout: ephemeral X25519 public key (32), AES-GCM nonce (12),
// ciphertext with its 16-byte tag.
const (
	ephemeralLen = 32
	nonceLen     = 12
	tagLen       = 16
	minBlobLen   = ephemeralLen + nonceLen + tagLen
	tokenKeyLen  = 32
)

// tokenInfo is the HKDF info of the pairing token seal.
const tokenInfo = "reeve pair token v1"

// ErrBadKey is a key of the wrong shape.
var ErrBadKey = errors.New("pairing: not an x25519 key")

// ErrSealed is a blob that does not open: a wrong key or a changed byte.
var ErrSealed = errors.New("pairing: sealed blob does not open")

// GenerateX25519Key makes an encryption key pair (PROTOCOL section 8.8):
// every machine owns an X25519 key next to its ed25519 node key.
func GenerateX25519Key() (private, public []byte, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("pairing: generate x25519: %w", err)
	}
	return k.Bytes(), k.PublicKey().Bytes(), nil
}

// Seal encrypts plaintext to the recipient's X25519 public key: an
// ephemeral X25519 ECDH, HKDF-SHA256 with the ephemeral and the recipient
// public keys as the salt and "reeve pair token v1" as the info, and
// AES-256-GCM under a fresh 12-byte nonce. The blob is the ephemeral
// public key, the nonce and the ciphertext, so the recipient needs
// nothing but its private key to open it. The token never crosses the
// wire in the clear.
func Seal(recipientX25519, plaintext []byte) ([]byte, error) {
	if len(recipientX25519) != ephemeralLen {
		return nil, fmt.Errorf("%w: recipient public key is %d bytes, want %d", ErrBadKey, len(recipientX25519), ephemeralLen)
	}
	remote, err := ecdh.X25519().NewPublicKey(recipientX25519)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadKey, err)
	}
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("pairing: generate ephemeral key: %w", err)
	}
	// ECDH refuses the low-order points whose shared secret is all zeros.
	shared, err := ephemeral.ECDH(remote)
	if err != nil {
		return nil, fmt.Errorf("%w: recipient public key: %v", ErrBadKey, err)
	}
	ephemeralPub := ephemeral.PublicKey().Bytes()
	gcm, err := tokenKey(shared, ephemeralPub, recipientX25519)
	if err != nil {
		return nil, err
	}
	// The AEAD generates the nonce and prepends it to the ciphertext, which
	// is the blob layout: ephemeral key, nonce, ciphertext.
	blob := make([]byte, 0, minBlobLen+len(plaintext))
	blob = append(blob, ephemeralPub...)
	blob = gcm.Seal(blob, nil, plaintext, nil)
	return blob, nil
}

// Open is Seal's other side: the blob opened with the recipient's X25519
// private key. A wrong key or a changed byte fails authentication.
func Open(recipientPriv, blob []byte) ([]byte, error) {
	if len(recipientPriv) != ephemeralLen {
		return nil, fmt.Errorf("%w: recipient private key is %d bytes, want %d", ErrBadKey, len(recipientPriv), ephemeralLen)
	}
	if len(blob) < minBlobLen {
		return nil, fmt.Errorf("%w: blob is %d bytes, want at least %d", ErrSealed, len(blob), minBlobLen)
	}
	priv, err := ecdh.X25519().NewPrivateKey(recipientPriv)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadKey, err)
	}
	ephemeralPub := blob[:ephemeralLen]
	remote, err := ecdh.X25519().NewPublicKey(ephemeralPub)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSealed, err)
	}
	shared, err := priv.ECDH(remote)
	if err != nil {
		// A low-order ephemeral key: refuse rather than derive from zeros.
		return nil, fmt.Errorf("%w: %v", ErrSealed, err)
	}
	gcm, err := tokenKey(shared, ephemeralPub, priv.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, nil, blob[ephemeralLen:], nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSealed, err)
	}
	return plaintext, nil
}

// tokenKey derives the AES-256-GCM AEAD: HKDF-SHA256 over the shared
// secret, salted with the ephemeral and the recipient public keys, so the
// key is bound to both ends of this exchange.
func tokenKey(shared, ephemeralPub, recipientPub []byte) (cipher.AEAD, error) {
	salt := make([]byte, 0, len(ephemeralPub)+len(recipientPub))
	salt = append(salt, ephemeralPub...)
	salt = append(salt, recipientPub...)
	key, err := hkdf.Key(sha256.New, shared, salt, tokenInfo, tokenKeyLen)
	if err != nil {
		return nil, fmt.Errorf("pairing: derive token key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("pairing: %w", err)
	}
	gcm, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, fmt.Errorf("pairing: %w", err)
	}
	return gcm, nil
}

// NewToken makes a pairing token: 32 random bytes as unpadded base64url,
// and the sha256 of the token string, which is what the server keeps.
func NewToken() (token string, sum [32]byte, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", [32]byte{}, fmt.Errorf("pairing: token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(raw)
	return token, sha256.Sum256([]byte(token)), nil
}
