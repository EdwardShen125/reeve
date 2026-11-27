package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// tlsNode is a node key with its id.
func tlsNode(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// tlsServer serves leaf under a TLS listener the way serve does, for one
// test, and returns its URL.
func tlsServer(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Reeve-Protocol-Version", "1")
		_, _ = io.WriteString(w, "ok")
	}))
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s.URL
}

// tlsClient is a client whose only verification is verify.
func tlsClient(verify func(tls.ConnectionState) error) *http.Client {
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, VerifyConnection: verify}, // #nosec G402 -- the pin is VerifyConnection
	}}
}

func get(t *testing.T, c *http.Client, url string) error {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		t.Fatal("no peer certificate on the connection")
	}
	return nil
}

// The certificate is issued once, stored 0644 under a 0700 directory,
// carries the node id as CN and SAN URI, the names and addresses as SANs,
// and is a server leaf valid for ten years; a second call keeps the file.
func TestEnsureCertIssuesOnceAndKeepsTheFile(t *testing.T) {
	home := t.TempDir()
	key := tlsNode(t)
	id := NodeID(key.Public())
	names := []string{"box", "box.local"}
	ips := []net.IP{net.ParseIP("100.64.0.9"), net.ParseIP("127.0.0.1")}

	pem, created, err := EnsureCert(home, key, names, ips)
	if err != nil || !created {
		t.Fatalf("first ensure: created=%v err=%v", created, err)
	}
	path := CertPath(home)
	if path != filepath.Join(home, "identity", "tls", "tls.crt") {
		t.Fatalf("path %q", path)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Windows reports 0666 for files and 0777 for directories: the mode
	// claims are Unix-only (the profile ACL protects the directory there).
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o644 {
		t.Fatalf("file mode %v", info.Mode())
	}
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && dir.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", dir.Mode())
	}
	// No second copy of the private key anywhere under identity/.
	entries, _ := os.ReadDir(filepath.Join(home, "identity", "tls"))
	if len(entries) != 1 || entries[0].Name() != "tls.crt" {
		t.Fatalf("identity/tls holds %v", entries)
	}

	leaf, err := ParseCert(pem)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Subject.CommonName != id || len(leaf.URIs) != 1 || leaf.URIs[0].String() != "reeve:"+id {
		t.Fatalf("subject %q uris %v, want CN %s and reeve:%s", leaf.Subject.CommonName, leaf.URIs, id, id)
	}
	if strings.Join(leaf.DNSNames, ",") != "box,box.local" || len(leaf.IPAddresses) != 2 {
		t.Fatalf("sans %v %v", leaf.DNSNames, leaf.IPAddresses)
	}
	if leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatalf("usage %d %v", leaf.KeyUsage, leaf.ExtKeyUsage)
	}
	if leaf.IsCA || !leaf.BasicConstraintsValid {
		t.Fatalf("the leaf is a CA: %+v", leaf.BasicConstraintsValid)
	}
	if y := leaf.NotAfter.Sub(leaf.NotBefore); y < 10*365*24*time.Hour || y > 10*365*24*time.Hour+time.Hour {
		t.Fatalf("validity %s", y)
	}
	if NodeID(leaf.PublicKey) != id {
		t.Fatalf("the certificate key derives %s", NodeID(leaf.PublicKey))
	}
	if Fingerprint(pem) == "" || len(Fingerprint(pem)) != 64 {
		t.Fatalf("fingerprint %q", Fingerprint(pem))
	}

	// The stored file is what came back, and a second call keeps it.
	onDisk, _ := os.ReadFile(path)
	if string(onDisk) != string(pem) {
		t.Fatal("the file is not what ensure returned")
	}
	again, created, err := EnsureCert(home, key, names, ips)
	if err != nil || created || string(again) != string(pem) {
		t.Fatalf("second ensure: created=%v err=%v same=%v", created, err, string(again) == string(pem))
	}
	// Order and case in the inputs are not a change.
	_, created, err = EnsureCert(home, key, []string{"BOX.local", "box"}, []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("100.64.0.9")})
	if err != nil || created {
		t.Fatalf("reordered inputs: created=%v err=%v", created, err)
	}

	// Certificate builds the pair from the leaf and the node key.
	pair, err := Certificate(pem, key)
	if err != nil || pair.Leaf == nil || len(pair.Certificate) != 1 || pair.PrivateKey.(ed25519.PrivateKey).Equal(key) == false {
		t.Fatalf("certificate: %v", err)
	}
}

// A certificate whose key derives another node id is refused by
// Certificate, and regenerated by EnsureCert: the node id is the pin.
func TestEnsureCertRegeneratesOnKeyChange(t *testing.T) {
	home := t.TempDir()
	old := tlsNode(t)
	pem, _, err := EnsureCert(home, old, []string{"box"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Certificate(pem, tlsNode(t)); err == nil || !strings.Contains(err.Error(), "for node") {
		t.Fatalf("a leaf for another node key was accepted: %v", err)
	}
	key := tlsNode(t)
	pem, created, err := EnsureCert(home, key, []string{"box"}, nil)
	if err != nil || !created {
		t.Fatalf("after a key change: created=%v err=%v", created, err)
	}
	leaf, _ := ParseCert(pem)
	if NodeID(leaf.PublicKey) != NodeID(key.Public()) {
		t.Fatal("the regenerated certificate is not for the new key")
	}
}

// Regeneration on a damaged file, a changed SAN set and a near expiry.
func TestEnsureCertRegeneratesWhenStale(t *testing.T) {
	home := t.TempDir()
	key := tlsNode(t)
	if err := os.MkdirAll(filepath.Join(home, "identity", "tls"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Unparsable.
	if err := os.WriteFile(CertPath(home), []byte("not a certificate"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, created, err := EnsureCert(home, key, []string{"box"}, nil); err != nil || !created {
		t.Fatalf("damaged: created=%v err=%v", created, err)
	}
	// SAN set differs.
	_, created, err := EnsureCert(home, key, []string{"box", "other"}, []net.IP{net.ParseIP("10.1.2.3")})
	if err != nil || !created {
		t.Fatalf("sans changed: created=%v err=%v", created, err)
	}
	leaf, _ := ParseCert(readCert(t, CertPath(home)))
	if len(leaf.DNSNames) != 2 || len(leaf.IPAddresses) != 1 {
		t.Fatalf("sans after regeneration %+v %+v", leaf.DNSNames, leaf.IPAddresses)
	}
	// Expires within thirty days.
	expiring, err := IssueCert(key, []string{"box", "other"}, []net.IP{net.ParseIP("10.1.2.3")}, time.Now().Add(-CertValidity+time.Hour), CertValidity)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(CertPath(home), expiring, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, created, err := EnsureCert(home, key, []string{"box", "other"}, []net.IP{net.ParseIP("10.1.2.3")}); err != nil || !created {
		t.Fatalf("expiring: created=%v err=%v", created, err)
	}
	leaf, _ = ParseCert(readCert(t, CertPath(home)))
	if time.Until(leaf.NotAfter) < 365*24*time.Hour {
		t.Fatal("the regenerated certificate is still about to expire")
	}
}

func readCert(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Over a real TLS handshake: a client pinned to the right node id passes;
// a server whose certificate derives another node id is refused with both
// ids named; an expired leaf is refused; the first-contact check passes
// any self-signed leaf that is valid.
func TestVerifyPeerPinsTheNodeID(t *testing.T) {
	key := tlsNode(t)
	id := NodeID(key.Public())
	pem, err := IssueCert(key, []string{"box"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Now(), CertValidity)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := Certificate(pem, key)
	if err != nil {
		t.Fatal(err)
	}
	url := tlsServer(t, cert)

	if err := get(t, tlsClient(VerifyPeer(id)), url); err != nil {
		t.Fatalf("pinned to the right node id: %v", err)
	}
	if err := get(t, tlsClient(VerifySelfSigned), url); err != nil {
		t.Fatalf("first contact: %v", err)
	}

	other := NodeID(tlsNode(t).Public())
	err = get(t, tlsClient(VerifyPeer(other)), url)
	if err == nil || !strings.Contains(err.Error(), other) || !strings.Contains(err.Error(), id) {
		t.Fatalf("pinned to another node id: %v", err)
	}
	if err := get(t, tlsClient(VerifyPeer("")), url); err == nil {
		t.Fatal("an empty pin verified")
	}

	// An expired leaf: refused by the pin and by the first-contact check.
	expired, err := IssueCert(key, []string{"box"}, nil, time.Now().Add(-2*time.Hour), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	expiredCert, err := Certificate(expired, key)
	if err != nil {
		t.Fatal(err)
	}
	expiredURL := tlsServer(t, expiredCert)
	err = get(t, tlsClient(VerifyPeer(id)), expiredURL)
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired leaf with the pin: %v", err)
	}
	if err := get(t, tlsClient(VerifySelfSigned), expiredURL); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired leaf at first contact: %v", err)
	}

	// A leaf signed by another key (so not self-signed) is refused even
	// when its own key derives the expected node id.
	_, parent, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed := issueSignedBy(t, key, parent)
	forgedURL := tlsServer(t, signed)
	if err := get(t, tlsClient(VerifyPeer(id)), forgedURL); err == nil || !strings.Contains(err.Error(), "not self-signed") {
		t.Fatalf("a leaf signed by another key: %v", err)
	}
	if err := get(t, tlsClient(VerifySelfSigned), forgedURL); err == nil {
		t.Fatal("first contact accepted a leaf that is not self-signed")
	}
}

// issueSignedBy issues a leaf for key's public key signed by parent.
func issueSignedBy(t *testing.T, key, parent ed25519.PrivateKey) tls.Certificate {
	t.Helper()
	tmpl, err := x509.ParseCertificate(mustLeafDER(t, key))
	if err != nil {
		t.Fatal(err)
	}
	// Rebuild the template from the parsed leaf, signed by the parent.
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: tmpl.SerialNumber, Subject: tmpl.Subject, NotBefore: tmpl.NotBefore, NotAfter: tmpl.NotAfter,
		KeyUsage: tmpl.KeyUsage, ExtKeyUsage: tmpl.ExtKeyUsage, BasicConstraintsValid: true, URIs: tmpl.URIs, DNSNames: tmpl.DNSNames,
	}, &x509.Certificate{SerialNumber: tmpl.SerialNumber, Subject: tmpl.Subject, NotBefore: tmpl.NotBefore, NotAfter: tmpl.NotAfter, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}, key.Public(), parent)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}
}

func mustLeafDER(t *testing.T, key ed25519.PrivateKey) []byte {
	t.Helper()
	pem, err := IssueCert(key, []string{"box"}, nil, time.Now(), CertValidity)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ParseCert(pem)
	if err != nil {
		t.Fatal(err)
	}
	return leaf.Raw
}
