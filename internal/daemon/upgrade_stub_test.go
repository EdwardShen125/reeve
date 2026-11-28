package daemon

// The stub for the handoff test (upgrade_unix_test.go): this test binary
// re-executed as the new reeve. Controlled by environment only:
//
//	REEVE_UPGRADE_STUB=<version>        makes the binary the stub; `version` prints it
//	REEVE_UPGRADE_STUB_HELLO=<version>  what its hello answers instead (the wrong-version leg)
//
// `serve --home <root> [--listen <addr>]` is the daemon a handoff starts,
// started as cmd/reeve serve starts it: the job store opened for the
// handoff job (jobs.OpenHandoff), the control endpoint served with the
// real daemon's control handler, the network address taken once it is
// free, the self-check (CompleteHandoff, the real hello over its own
// control socket), and then serving until the daemon asks to be stopped.
// What it saw and what the self-check said are written under the data
// root for the test to read.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/policy"
)

// The stub's files under the data root.
const (
	stubRecordFile = "stub-handoff.json"
	stubResultFile = "stub-result.json"
)

// stubRecord is what the stub was started with.
type stubRecord struct {
	Argv    []string `json:"argv"`
	Handoff string   `json:"handoff"`
	PID     int      `json:"pid"`
	Listen  string   `json:"listen"`
	Version string   `json:"version"`
}

// stubResult is what the stub's self-check said.
type stubResult struct {
	Err string `json:"err,omitempty"`
}

func TestMain(m *testing.M) {
	if v := os.Getenv("REEVE_UPGRADE_STUB"); v != "" {
		os.Exit(upgradeStub(v))
	}
	os.Exit(m.Run())
}

// upgradeStub is the stub reeve: `version` prints the version, `serve` is
// the daemon, anything else exits 0.
func upgradeStub(version string) int {
	args := os.Args[1:]
	if len(args) == 0 {
		return 0
	}
	switch args[0] {
	case "version":
		fmt.Println(version)
		return 0
	case "serve":
		return upgradeStubServe(version, args[1:])
	}
	return 0
}

// upgradeStubServe is the handoff daemon. It does not return before it
// has served: the stop is the daemon's own (CompleteHandoff's rollback),
// or a signal from the test.
func upgradeStubServe(version string, args []string) int {
	var home, listen string
	for i := 0; i+1 < len(args); i += 2 {
		switch args[i] {
		case "--home":
			home = args[i+1]
		case "--listen":
			listen = args[i+1]
		}
	}
	if home == "" {
		fmt.Fprintln(os.Stderr, "stub: no --home")
		return 2
	}
	handoff, _ := HandoffFromEnv()
	rec := stubRecord{Argv: os.Args, Handoff: handoff.String(), PID: os.Getpid(), Listen: listen, Version: version}
	if hello := os.Getenv("REEVE_UPGRADE_STUB_HELLO"); hello != "" {
		rec.Version = hello
	}
	if err := writeStubJSON(filepath.Join(home, stubRecordFile), rec); err != nil {
		fmt.Fprintln(os.Stderr, "stub:", err)
		return 2
	}
	// Wait for the listen address the previous daemon is still on.
	deadline := time.Now().Add(HandoffTimeout)
	for listen != "" && time.Now().Before(deadline) {
		if ln, err := net.Listen("tcp", listen); err == nil {
			_ = ln.Close()
			break
		} else {
			time.Sleep(50 * time.Millisecond)
		}
	}
	// The store, keeping the handoff job; the previous daemon may still
	// be closing it.
	var (
		store *jobs.Store
		err   error
	)
	if handoff.JobID != "" {
		store, err = jobs.OpenHandoff(home, handoff.JobID)
	} else {
		store, err = jobs.Open(home)
	}
	if err != nil {
		return finishStub(home, err)
	}
	defer func() { _ = store.Close() }()
	stop := make(chan struct{})
	cfg := &config.Config{Node: config.Node{Name: "win11-pro"}, Listen: listen, Network: config.Network{TLS: config.TLSAuto}}
	cfg.Upgrade.ManifestURL = config.DefaultManifestURL
	s := New(Options{
		Config: cfg, Version: rec.Version, Methods: testMethods, Capabilities: []string{}, Stop: stop,
		Log:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		Home: home, Jobs: store, Policy: policy.New(policy.Rules{Egress: "allow"}),
	})
	// The control endpoint, as serve serves it: the owner's face. The
	// previous daemon may still answer on it for a moment.
	cln, err := listenControlStub(home)
	if err != nil {
		return finishStub(home, err)
	}
	go func() { _ = NewHTTPServer(s.ControlHandler()).Serve(cln) }()
	// The network address, once free: proof the old listener closed.
	if listen != "" {
		nln, err := net.Listen("tcp", listen)
		if err != nil {
			return finishStub(home, err)
		}
		go func() { _ = NewHTTPServer(s.Handler()).Serve(nln) }()
	}
	// The self-check, as serve runs it.
	ctx, cancel := context.WithTimeout(context.Background(), HandoffTimeout)
	defer cancel()
	res := stubResult{}
	if err := s.CompleteHandoff(ctx, handoff); err != nil {
		res.Err = err.Error()
	}
	if err := writeStubJSON(filepath.Join(home, stubResultFile), res); err != nil {
		fmt.Fprintln(os.Stderr, "stub:", err)
		return 2
	}
	<-stop
	return 0
}

// listenControlStub is control.Listen with the handoff's wait.
func listenControlStub(home string) (net.Listener, error) {
	deadline := time.Now().Add(HandoffTimeout)
	for {
		cln, err := control.Listen(home)
		if err == nil || !errors.Is(err, control.ErrRunning) || time.Now().After(deadline) {
			return cln, err
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// finishStub records the failure and exits nonzero.
func finishStub(home string, err error) int {
	_ = writeStubJSON(filepath.Join(home, stubResultFile), stubResult{Err: err.Error()})
	fmt.Fprintln(os.Stderr, "stub:", err)
	return 2
}

func writeStubJSON(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	// #nosec G306 -- the test's own record under its temp data root.
	return os.WriteFile(path, b, 0o600)
}
