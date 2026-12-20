package daemon

import (
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// stopSrv is a daemon with an audit chain and a Stop channel: what
// reeve.stop needs, and the resolver that makes the network face a paired
// principal who is not the owner.
func stopSrv(t *testing.T) (testSrv, string, <-chan struct{}) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	aud, err := audit.Open(home, "ed19:9c1a7f04", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })
	stop := make(chan struct{})
	s := New(Options{
		Config:       &config.Config{Node: config.Node{Name: "win11-pro"}},
		Resolver:     fakeResolver{owner: false},
		Key:          priv,
		Card:         builtCard(time.Now().UTC()),
		Version:      "0.0.0-test",
		Methods:      testMethods,
		Capabilities: []string{},
		Audit:        aud,
		Stop:         stop,
		Home:         home,
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	pub := priv.Public().(ed25519.PublicKey)
	return testSrv{s: s, h: s.Handler(), ctl: s.ControlHandler(), pub: pub, priv: priv}, home, stop
}

// reeve.stop is the owner's: over the control endpoint the answer says
// stopping and the daemon's Stop is closed after the answer went out,
// with a row in the audit chain naming the owner and no key asked (it is
// not one of section 4's methods); a paired principal on the network face
// gets method_not_found and stops nothing; hello on either face never
// lists it.
func TestStopIsTheOwnersAndUnadvertised(t *testing.T) {
	ts, home, stop := stopSrv(t)
	// A paired principal who is not the owner: not found, nothing closed.
	if rpcErr := secretCall(t, ts.h, "reeve.stop", map[string]any{}).Error; rpcErr == nil || rpcErr.Code != wire.CodeMethodNotFound {
		t.Fatalf("stop on the network face: %v", rpcErr)
	}
	select {
	case <-stop:
		t.Fatal("a paired principal stopped the daemon")
	default:
	}
	// The owner over the control endpoint: stopping, then the stop. The
	// answer is on the wire before the channel closes.
	resp := secretOK(t, ts.ctl, "reeve.stop", map[string]any{})
	var got stopResult
	if err := resultInto(t, resp, &got); err != nil || !got.Stopping {
		t.Fatalf("the answer: %v %+v", err, got)
	}
	select {
	case <-stop:
	case <-time.After(2 * time.Second):
		t.Fatal("the daemon was not asked to stop")
	}
	rows := auditRows(t, home)
	if n := len(rows); n != 1 || rows[0].Kind != "policy_mutation" || rows[0].Op != methodStop || rows[0].Principal == "" || rows[0].Outcome != "allowed" {
		t.Fatalf("the audit rows: %+v", rows)
	}
	// Hello on either face lists it on neither.
	for name, h := range map[string]http.Handler{"network": ts.h, "control": ts.ctl} {
		_, resp := rpc(t, h, "192.0.2.1:1", "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, nil)
		var out wire.HelloResult
		if err := resultInto(t, resp, &out); err != nil {
			t.Fatal(err)
		}
		if slices.Contains(out.ServerInfo.Methods, methodStop) || slices.Contains(out.Capabilities, methodStop) {
			t.Errorf("hello on the %s face advertises %s", name, methodStop)
		}
	}
	// A daemon given no Stop says so and goes on: the answer is stopping
	// false, which a caller reads as "nothing will close". Only the
	// channel is taken away: the once is left as the first stop's timer
	// finished it (sync.Once stores its done after the closure, which is
	// after the close the test read, so resetting it here would race).
	ts.s.opt.Stop = nil
	resp = secretOK(t, ts.ctl, "reeve.stop", map[string]any{})
	if err := resultInto(t, resp, &got); err != nil || got.Stopping {
		t.Fatalf("without a Stop channel: %v %+v", err, got)
	}
}
