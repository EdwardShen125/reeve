package pairing

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
)

// Surfaces a pairing can grant (PROTOCOL section 8.8): what the node may
// call. They are command-surface granularity, granted by the owner at
// approval, and the policy engine checks them at its surface gate.
const (
	SurfaceExec     = "exec"
	SurfaceDelegate = "delegate"
	SurfaceTransfer = "transfer"
)

// PendingTTL is how long a pairing request waits for the owner
// (PROTOCOL section 15: 1 h, policy-overridable).
const PendingTTL = time.Hour

// Pending is a pairing request the owner has not decided yet. The keys are
// the ones the caller sent in the signed body; the server verified the
// signature against SigningKey and that NodeID derives from it before
// the request came here.
type Pending struct {
	// PairingID is the handle the caller polls with; assigned on Add.
	PairingID string `json:"pairingId"`
	// NodeID is the caller's node id: KeyID(SigningKey).
	NodeID string `json:"nodeId"`
	// SigningKey is the caller's ed25519 public key.
	SigningKey ed25519.PublicKey `json:"signingKey"`
	// EncryptionKey is the caller's X25519 public key the token is sealed to.
	EncryptionKey []byte `json:"encryptionKey"`
	// Surfaces are what the caller asked for; the owner decides.
	Surfaces []string `json:"surfaces"`
	// Owner is the caller's wish to be an owner of this machine; the
	// owner decides at approve.
	Owner bool `json:"owner,omitempty"`
	// ClientInfo is what the caller says about itself (name, version).
	ClientInfo map[string]string `json:"clientInfo,omitempty"`
	// FirstSeen is when the request arrived.
	FirstSeen time.Time `json:"firstSeen"`
}

// Errors of the pending list. Each names the field that is wrong.
var (
	// ErrInvalidPending: a request that does not validate.
	ErrInvalidPending = errors.New("pairing: invalid pairing request")
	// ErrDuplicatePending: a request with a pairing id already pending.
	ErrDuplicatePending = errors.New("pairing: pairing id already pending")
)

// PendingList is the in-memory pending requests. Pending requests are not
// stored: a daemon restart forgets them and the caller asks again. Safe
// for concurrent use.
type PendingList struct {
	mu sync.Mutex
	m  map[string]Pending
}

// NewPendingList makes an empty list.
func NewPendingList() *PendingList {
	return &PendingList{m: map[string]Pending{}}
}

// NewPairingID is a fresh pairing id: "p-" plus 12 hex characters.
func NewPairingID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failing is fatal in Go 1.24+ anyway; never reuse.
		panic("pairing: pairing id: " + err.Error())
	}
	return "p-" + hex.EncodeToString(b[:])
}

// ValidSurface reports whether s is a surface a pairing can grant.
func ValidSurface(s string) bool {
	switch s {
	case SurfaceExec, SurfaceDelegate, SurfaceTransfer:
		return true
	}
	return false
}

// Add validates p and records it under its pairing id, which is assigned
// when p carries none. FirstSeen is now. The list keeps its own copy of
// the slices and the map. A wrong field is ErrInvalidPending naming it; a
// pairing id already pending is ErrDuplicatePending. It returns the id.
func (l *PendingList) Add(p Pending, now time.Time) (string, error) {
	if len(p.SigningKey) != ed25519.PublicKeySize {
		return "", fmt.Errorf("%w: signingKey is %d bytes, want %d", ErrInvalidPending, len(p.SigningKey), ed25519.PublicKeySize)
	}
	if p.NodeID == "" {
		return "", fmt.Errorf("%w: nodeId is empty", ErrInvalidPending)
	}
	if id := KeyID(p.SigningKey); id != p.NodeID {
		return "", fmt.Errorf("%w: nodeId %q is not derived from signingKey (%s)", ErrInvalidPending, p.NodeID, id)
	}
	if len(p.EncryptionKey) != ephemeralLen {
		return "", fmt.Errorf("%w: encryptionKey is %d bytes, want %d", ErrInvalidPending, len(p.EncryptionKey), ephemeralLen)
	}
	if len(p.Surfaces) == 0 {
		return "", fmt.Errorf("%w: surfaces is empty", ErrInvalidPending)
	}
	for _, s := range p.Surfaces {
		if !ValidSurface(s) {
			return "", fmt.Errorf("%w: surfaces has %q, want only %s, %s or %s", ErrInvalidPending, s, SurfaceExec, SurfaceDelegate, SurfaceTransfer)
		}
	}
	p.PairingID = strings.TrimSpace(p.PairingID)
	if p.PairingID == "" {
		p.PairingID = NewPairingID()
	}
	p.SigningKey = slices.Clone(p.SigningKey)
	p.EncryptionKey = slices.Clone(p.EncryptionKey)
	p.Surfaces = slices.Clone(p.Surfaces)
	if p.ClientInfo != nil {
		p.ClientInfo = maps.Clone(p.ClientInfo)
	}
	p.FirstSeen = now.UTC()

	l.mu.Lock()
	defer l.mu.Unlock()
	if _, dup := l.m[p.PairingID]; dup {
		return "", fmt.Errorf("%w: %s", ErrDuplicatePending, p.PairingID)
	}
	l.m[p.PairingID] = p
	return p.PairingID, nil
}

// Get is a pending request by pairing id, as a copy.
func (l *PendingList) Get(pairingID string) (Pending, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	p, ok := l.m[pairingID]
	if !ok {
		return Pending{}, false
	}
	p.SigningKey = slices.Clone(p.SigningKey)
	p.EncryptionKey = slices.Clone(p.EncryptionKey)
	p.Surfaces = slices.Clone(p.Surfaces)
	p.ClientInfo = maps.Clone(p.ClientInfo)
	return p, true
}

// All is every pending request, oldest first, as copies.
func (l *PendingList) All() []Pending {
	l.mu.Lock()
	out := make([]Pending, 0, len(l.m))
	for _, p := range l.m {
		out = append(out, p)
	}
	l.mu.Unlock()
	slices.SortFunc(out, func(a, b Pending) int {
		if c := a.FirstSeen.Compare(b.FirstSeen); c != 0 {
			return c
		}
		return strings.Compare(a.PairingID, b.PairingID)
	})
	for i := range out {
		out[i].SigningKey = slices.Clone(out[i].SigningKey)
		out[i].EncryptionKey = slices.Clone(out[i].EncryptionKey)
		out[i].Surfaces = slices.Clone(out[i].Surfaces)
		out[i].ClientInfo = maps.Clone(out[i].ClientInfo)
	}
	return out
}

// Len is how many requests are pending.
func (l *PendingList) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.m)
}

// Expire drops the requests first seen more than PendingTTL before now
// and returns how many it dropped.
func (l *PendingList) Expire(now time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for id, p := range l.m {
		if now.Sub(p.FirstSeen) > PendingTTL {
			delete(l.m, id)
			n++
		}
	}
	return n
}

// Remove forgets a request: the owner decided, or the caller gave up.
// An unknown id is a no-op.
func (l *PendingList) Remove(pairingID string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.m, pairingID)
}
