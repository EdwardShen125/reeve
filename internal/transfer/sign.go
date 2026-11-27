package transfer

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// URLTTL is how long a signed download URL answers (PROTOCOL section 15:
// 10 minutes, fixed).
const URLTTL = 10 * time.Minute

// Subjects of a signature: a manifest file by its path, the bundle, or a
// chunk by "chunk/<n>".
const (
	SubjectBundle = "bundle.tar"
	SubjectChunk  = "chunk/"
)

// hkdfSalt and hkdfInfo domain-separate the URL key from every other use
// of the node key (card signatures): a different info string is a
// different key.
const (
	hkdfSalt = "reeve/transfer/url/v1"
	hkdfInfo = "pull url"
)

// URLKey derives the HMAC key for signed download URLs from the node's
// signing key: HKDF-SHA256(ikm = node key, salt = hkdfSalt, info =
// hkdfInfo), 32 bytes. Without a node key (a daemon serving unsigned
// cards) a random key is drawn once per process, so URLs stay valid only
// while that process lives.
func URLKey(node ed25519.PrivateKey) []byte {
	if len(node) == 0 {
		return fallbackKey()
	}
	// hkdf.Key cannot fail with sha256 and a 32-byte length.
	key, _ := hkdf.Key(sha256.New, node, []byte(hkdfSalt), hkdfInfo, sha256.Size)
	return key
}

var fallback = sync.OnceValue(func() []byte {
	b := make([]byte, sha256.Size)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return b
})

func fallbackKey() []byte { return fallback() }

// message is what a signature covers: transferId, the subject and the
// expiry in unix seconds, separated by "|".
func message(transferID, subject string, exp int64) string {
	return transferID + "|" + subject + "|" + strconv.FormatInt(exp, 10)
}

// Sign is the hex HMAC-SHA256 over (transferId, subject, exp) with key.
func Sign(key []byte, transferID, subject string, exp int64) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(message(transferID, subject, exp)))
	return hex.EncodeToString(mac.Sum(nil))
}

// Verify checks a signature and its expiry against now. The error says
// which of the two failed, for the 403 body.
func Verify(key []byte, transferID, subject string, exp int64, sig string, now time.Time) error {
	given, err := hex.DecodeString(sig)
	if err != nil {
		return errors.New("bad signature")
	}
	want, _ := hex.DecodeString(Sign(key, transferID, subject, exp))
	if !hmac.Equal(given, want) {
		return errors.New("bad signature")
	}
	if now.Unix() > exp {
		return errors.New("expired")
	}
	return nil
}

// Expiry is the exp of a URL signed now.
func Expiry(now time.Time) int64 { return now.Add(URLTTL).Unix() }

// SignedURL is the path and query for a signed download: base is the
// endpoint (/v1/transfers/<id>/file), query the parameters it takes, so
// the signature covers exactly what the handler will read back.
func SignedURL(key []byte, base, transferID, subject string, now time.Time, query url.Values) string {
	exp := Expiry(now)
	if query == nil {
		query = url.Values{}
	}
	query.Set("exp", strconv.FormatInt(exp, 10))
	query.Set("sig", Sign(key, transferID, subject, exp))
	return base + "?" + query.Encode()
}
