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

// Subjects of a signature (PROTOCOL 8.3): a chunk by its number, so the
// message is TX|N|EXP; a manifest file by "file:<path>", TX|file:PATH|EXP;
// and the bundle by its name, TX|bundle.tar|EXP.
const SubjectBundle = "bundle.tar"

// SubjectChunk is what a chunk's signature covers: its index.
func SubjectChunk(n int) string { return strconv.Itoa(n) }

// SubjectFile is what a file's signature covers: "file:" and its manifest path.
func SubjectFile(p string) string { return "file:" + p }

// The two reasons a signed URL is refused, for the 403 body.
var (
	ErrURLSignature = errors.New("bad signature")
	ErrURLExpired   = errors.New("expired")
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

// Message is what a signature covers: transferId, the subject and the
// expiry in unix seconds, separated by "|": TX|N|EXP for a chunk,
// TX|file:PATH|EXP for a file, TX|bundle.tar|EXP for the bundle.
func Message(transferID, subject string, exp int64) string {
	return transferID + "|" + subject + "|" + strconv.FormatInt(exp, 10)
}

// Sign is the hex HMAC-SHA256 over Message with key.
func Sign(key []byte, transferID, subject string, exp int64) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(Message(transferID, subject, exp)))
	return hex.EncodeToString(mac.Sum(nil))
}

// Verify checks a signature and its expiry against now: ErrURLSignature
// for a signature that is not ours over this message, ErrURLExpired for
// one that was.
func Verify(key []byte, transferID, subject string, exp int64, sig string, now time.Time) error {
	given, err := hex.DecodeString(sig)
	if err != nil || len(given) != sha256.Size {
		return ErrURLSignature
	}
	want, _ := hex.DecodeString(Sign(key, transferID, subject, exp))
	if !hmac.Equal(given, want) {
		return ErrURLSignature
	}
	if now.Unix() > exp {
		return ErrURLExpired
	}
	return nil
}

// Expiry is the exp of a URL signed now.
func Expiry(now time.Time) int64 { return now.Add(URLTTL).Unix() }

// SignedURL is the path and query for a signed download: base is the
// endpoint (/v1/transfer/<id>/file), query the parameters it takes, so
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
