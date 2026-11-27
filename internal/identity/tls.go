package identity

// The self-signed server certificate (M2.6). Design decision: the
// certificate's public key IS the node key. The leaf is an X.509 Ed25519
// certificate, self-signed, with Subject CN = the node id, a SAN URI
// reeve:<nodeId>, and the node name, the hostname and the interface
// addresses as DNS and IP SANs.
//
// A client that knows a server's node id (from identity/pairings.json after
// pairing, or from a card it already trusts) verifies the TLS server by
// checking that the leaf is self-signed and that KeyID(leaf.PublicKey) is
// the expected node id. There is no trust-on-first-use after the first
// pairing and no CA to distribute: the node id is the pin, and it is what
// the owner compares with `reeve hello` on that machine at the first
// contact (VerifySelfSigned).
//
// Only the certificate is stored (identity/tls/tls.crt, 0644): the private
// key is the node key, identity/node.key, and never has a second copy.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Certificate lifetime and renewal: ten years, regenerated when less than
// thirty days remain. The private key never rotates with it (it is the node
// key), so a renewal changes nothing a client pinned to the node id sees.
const (
	CertValidity = 10 * 365 * 24 * time.Hour
	RenewWithin  = 30 * 24 * time.Hour
	// certClockSkew backdates NotBefore so two machines a few minutes apart
	// agree that a freshly issued leaf is valid.
	certClockSkew = 5 * time.Minute
)

// CertDir and CertFile are where the leaf lives under a data root.
const (
	CertDir  = "tls"
	CertFile = "tls.crt"
)

// CertPath is <home>/identity/tls/tls.crt.
func CertPath(home string) string {
	return filepath.Join(home, "identity", CertDir, CertFile)
}

// EnsureCert makes sure <home>/identity/tls/tls.crt exists and is current,
// and returns its PEM. The file is written once and regenerated when it is
// missing or unparsable, when its public key no longer derives this node's
// id, when it expires within RenewWithin, or when the SAN set differs from
// names and ips. created says whether this call wrote the file. The
// directory is 0700 and the file 0644: the certificate is public.
func EnsureCert(home string, nodeKey ed25519.PrivateKey, names []string, ips []net.IP) (certPEM []byte, created bool, err error) {
	if len(nodeKey) != ed25519.PrivateKeySize {
		return nil, false, fmt.Errorf("identity: tls: the node key is %d bytes, want %d", len(nodeKey), ed25519.PrivateKeySize)
	}
	names, ips = normalizeSANs(names, ips)
	path := CertPath(home)
	existing, err := os.ReadFile(path) // #nosec G304 -- the path is the user's own reeve data root / certificate location
	switch {
	case err == nil:
		if why := certStale(existing, nodeKey, names, ips, time.Now()); why == "" {
			return existing, false, nil
		}
	case !errors.Is(err, fs.ErrNotExist):
		return nil, false, fmt.Errorf("identity: tls: %s: %w", path, err)
	}
	pem, err := IssueCert(nodeKey, names, ips, time.Now(), CertValidity)
	if err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false, fmt.Errorf("identity: tls: %w", err)
	}
	// Written to a temp file, chmoded to 0644 and renamed over the old one,
	// so a crash never leaves a half-written certificate.
	// #nosec G304 -- the path is the user's own reeve data root / certificate location.
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+CertFile+"-*")
	if err != nil {
		return nil, false, fmt.Errorf("identity: tls: %s: %w", path, err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // a no-op once path holds the file
	if err := writeSyncClose(tmp, pem); err != nil {
		return nil, false, fmt.Errorf("identity: tls: %s: %w", tmpName, err)
	}
	// The certificate is public; the private key is the node key, 0600 elsewhere.
	if err := os.Chmod(tmpName, 0o644); err != nil { // #nosec G302 -- a public certificate by design
		return nil, false, fmt.Errorf("identity: tls: %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return nil, false, fmt.Errorf("identity: tls: %s: %w", path, err)
	}
	return pem, true, nil
}

// IssueCert is the leaf Issue: self-signed Ed25519, CN = the node id, SAN
// URI reeve:<nodeId> (the opaque form, since net/url refuses a port that is
// not numeric and "reeve://ed19:<hex>" would be one), DNS SANs names and IP
// SANs ips, valid from now minus a skew for validity, DigitalSignature and
// ServerAuth only. It is not a CA: nothing signs with it but the node.
func IssueCert(nodeKey ed25519.PrivateKey, names []string, ips []net.IP, now time.Time, validity time.Duration) ([]byte, error) {
	nodeID := NodeID(nodeKey.Public())
	if nodeID == "" {
		return nil, errors.New("identity: tls: the node key is not an ed25519 key")
	}
	names, ips = normalizeSANs(names, ips)
	serial := make([]byte, 16)
	if _, err := rand.Read(serial); err != nil {
		return nil, fmt.Errorf("identity: tls: serial: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(serial),
		Subject:      pkix.Name{CommonName: nodeID},
		NotBefore:    now.Add(-certClockSkew),
		NotAfter:     now.Add(validity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		// BasicConstraintsValid with IsCA false: a leaf, so a verifier
		// never treats it as a root for anything but itself.
		BasicConstraintsValid: true,
		URIs:                  []*url.URL{{Scheme: "reeve", Opaque: nodeID}},
		DNSNames:              names,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, nodeKey.Public(), nodeKey)
	if err != nil {
		return nil, fmt.Errorf("identity: tls: create certificate: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// Certificate builds the tls.Certificate from the stored leaf and the node
// key, in memory. The leaf must be for the key (its public key must derive
// the same node id), or this is an error: a mismatched pair would serve an
// identity the node cannot prove.
func Certificate(certPEM []byte, nodeKey ed25519.PrivateKey) (tls.Certificate, error) {
	leaf, err := ParseCert(certPEM)
	if err != nil {
		return tls.Certificate{}, err
	}
	if got := NodeID(leaf.PublicKey); got != NodeID(nodeKey.Public()) {
		return tls.Certificate{}, fmt.Errorf("identity: tls: the stored certificate is for node %s, but the node key is %s; move identity/tls/%s aside to issue a new one", got, NodeID(nodeKey.Public()), CertFile)
	}
	return tls.Certificate{
		Certificate: [][]byte{leaf.Raw},
		PrivateKey:  nodeKey,
		Leaf:        leaf,
	}, nil
}

// ParseCert is the leaf in a PEM certificate, or the error naming it.
func ParseCert(certPEM []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("identity: tls: not a PEM certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("identity: tls: %w", err)
	}
	return leaf, nil
}

// Fingerprint is the sha256 of the certificate's DER, in hex: what serve
// prints at start and what an owner can compare with `reeve hello` on the
// machine.
func Fingerprint(certPEM []byte) string {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return ""
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:])
}

// VerifyPeer returns the TLS VerifyConnection for a client that knows the
// server's node id: the leaf must be self-signed, inside its validity
// window, and its public key must derive expectedNodeID. Anything else is
// an error naming both node ids. An empty expectedNodeID pins nothing, so
// it is refused: a pin that verifies everything is not a pin.
func VerifyPeer(expectedNodeID string) func(tls.ConnectionState) error {
	if expectedNodeID == "" {
		return func(tls.ConnectionState) error {
			return errors.New("identity: tls: no expected node id to pin the server to")
		}
	}
	return func(cs tls.ConnectionState) error { return verifyLeaf(cs, expectedNodeID, time.Now()) }
}

// VerifySelfSigned is the first contact's check (a pair request or poll to
// a server whose node id this machine does not know yet): the leaf is
// self-signed and valid. It proves continuity within the connection only;
// the node id it presents is what the owner compares with `reeve hello` on
// that machine before approving.
func VerifySelfSigned(cs tls.ConnectionState) error {
	return verifyLeaf(cs, "", time.Now())
}

// verifyLeaf is VerifyPeer at a clock. expectedNodeID empty skips the pin.
func verifyLeaf(cs tls.ConnectionState, expectedNodeID string, now time.Time) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("identity: tls: the server presented no certificate")
	}
	leaf := cs.PeerCertificates[0]
	// CheckSignature over the leaf's own TBS: the leaf is not a CA, so
	// CheckSignatureFrom would refuse it for the wrong reason.
	if err := leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature); err != nil {
		return errors.New("identity: tls: the server certificate is not self-signed")
	}
	if now.Before(leaf.NotBefore) {
		return fmt.Errorf("identity: tls: the server certificate is not valid before %s", leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	if now.After(leaf.NotAfter) {
		return fmt.Errorf("identity: tls: the server certificate expired at %s", leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	got := NodeID(leaf.PublicKey)
	if got == "" {
		return errors.New("identity: tls: the server certificate's key is not ed25519")
	}
	if expectedNodeID == "" {
		return nil
	}
	if got != expectedNodeID {
		return fmt.Errorf("identity: tls: the server presented node %s, expected %s", got, expectedNodeID)
	}
	return nil
}

// certStale says why the certificate on disk must be regenerated, or "".
func certStale(certPEM []byte, nodeKey ed25519.PrivateKey, names []string, ips []net.IP, now time.Time) string {
	leaf, err := ParseCert(certPEM)
	if err != nil {
		return "unparsable"
	}
	if got := NodeID(leaf.PublicKey); got != NodeID(nodeKey.Public()) {
		return "for node " + got
	}
	if err := leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature); err != nil {
		return "not self-signed"
	}
	if leaf.NotAfter.Sub(now) < RenewWithin {
		return "expires within " + RenewWithin.String()
	}
	if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return "not a server certificate"
	}
	if !slices.Equal(slices.Sorted(slices.Values(dnsNames(leaf))), names) {
		return "the DNS names changed"
	}
	if !slices.Equal(slices.Sorted(slices.Values(ipStrings(leaf.IPAddresses))), ipStrings(ips)) {
		return "the IP addresses changed"
	}
	return ""
}

// dnsNames is the leaf's DNS SANs, lowercased the way they are issued.
func dnsNames(leaf *x509.Certificate) []string {
	out := make([]string, 0, len(leaf.DNSNames))
	for _, n := range leaf.DNSNames {
		out = append(out, strings.ToLower(n))
	}
	return out
}

// normalizeSANs cleans the SAN lists into a canonical order: names are
// trimmed, lowercased, deduplicated and sorted; addresses are deduplicated
// in their shortest form and sorted by string.
func normalizeSANs(names []string, ips []net.IP) ([]string, []net.IP) {
	var outNames []string
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		if n != "" && !slices.Contains(outNames, n) {
			outNames = append(outNames, n)
		}
	}
	slices.Sort(outNames)
	var outIPs []net.IP
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		} else {
			ip = ip.To16()
		}
		if !slices.ContainsFunc(outIPs, ip.Equal) {
			outIPs = append(outIPs, ip)
		}
	}
	slices.SortFunc(outIPs, func(a, b net.IP) int { return strings.Compare(a.String(), b.String()) })
	return outNames, outIPs
}

// ipStrings is the addresses as they compare: their canonical text.
func ipStrings(ips []net.IP) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	slices.Sort(out)
	return out
}
