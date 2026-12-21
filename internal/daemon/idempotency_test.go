package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// idemBody is the JSON-RPC envelope rpc sends, for idemRaw.
func idemBody(t *testing.T, method string, params any) []byte {
	t.Helper()
	envelope := map[string]any{"jsonrpc": "2.0", "id": "t-1", "method": method}
	if params != nil {
		envelope["params"] = params
	}
	b, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// idemRaw sends body to a face with exactly the Idempotency-Key given: none
// with no argument, that value with one, blank or not. The answer is
// decoded as rpc decodes it.
func idemRaw(t *testing.T, h http.Handler, body []byte, key ...string) *wire.Response {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/v1/rpc", bytes.NewReader(body))
	for _, k := range key {
		r.Header.Set("Idempotency-Key", k)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	var resp wire.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("not a json-rpc body: %v: %s", err, rec.Body.String())
	}
	return &resp
}

func idemRPC(t *testing.T, h http.Handler, method string, params any, key ...string) *wire.Response {
	t.Helper()
	return idemRaw(t, h, idemBody(t, method, params), key...)
}

// jobOf decodes a Job answer.
func jobOf(t *testing.T, resp *wire.Response) wire.Job {
	t.Helper()
	var j wire.Job
	if err := json.Unmarshal(okResult(t, resp), &j); err != nil {
		t.Fatal(err)
	}
	return j
}

// wantReason asserts an error answer's code and reason.
func wantReason(t *testing.T, resp *wire.Response, code int, reason string) *wire.Error {
	t.Helper()
	e := wantError(t, resp, nil)
	if e.Code != code || e.Data.Reason != reason {
		t.Fatalf("got %+v, want %d %s", e, code, reason)
	}
	return e
}

// The four mutating methods refuse a request without an Idempotency-Key
// before anything is dispatched (PROTOCOL section 4): nothing runs, nothing
// is stored, and the refusal names the header and the method.
func TestIdempotencyKeyIsRequiredOnTheMutatingMethods(t *testing.T) {
	fr := &fakeRunner{result: exec.Result{ExitCode: 0}}
	ts := newExecServer(t, onRisk(), fr, time.Minute)
	calls := []struct {
		method string
		params any
	}{
		{"reeve.exec.run", map[string]any{"planId": "p-1"}},
		{"reeve.delegate", map[string]any{"task": "hi", "agent": "fake"}},
		{"reeve.approvals.decide", map[string]any{"jobId": "j-1", "requestId": "q-1", "outcome": wire.ApprovalOutcome{Outcome: wire.ApprovalCancelled}}},
		{"reeve.transfer.finalize", map[string]any{"txId": "t-1", "manifestHash": "sha256:x"}},
	}
	for _, c := range calls {
		for _, key := range [][]string{nil, {"   "}} {
			resp := idemRaw(t, ts.ctl, idemBody(t, c.method, c.params), key...)
			e := wantReason(t, resp, wire.CodeInvalidParams, "idempotency_key_required")
			if !strings.Contains(e.Message, "Idempotency-Key") || !strings.Contains(e.Message, c.method) {
				t.Fatalf("%s: message %q names neither the header nor the method", c.method, e.Message)
			}
		}
	}
	if fr.calls != 0 {
		t.Fatalf("the runner ran %d times", fr.calls)
	}
	if js, _ := ts.s.opt.Jobs.Jobs(""); len(js) != 0 {
		t.Fatalf("jobs stored: %v", js)
	}
	if rows := auditRows(t, ts.home); len(rows) != 0 {
		t.Fatalf("audit rows: %+v", rows)
	}
	// With a key the same requests reach their handlers, whatever each
	// then says: the refusals above were the key's and only the key's.
	for _, c := range calls {
		resp := idemRPC(t, ts.ctl, c.method, c.params, "k-required-0001")
		if e := wantError(t, resp, nil); strings.HasPrefix(e.Data.Reason, "idempotency_") {
			t.Fatalf("%s with a key: %+v", c.method, e)
		}
	}
	// The methods that need no key still need none.
	for _, c := range []struct {
		method string
		params any
	}{{"reeve.hello", wire.HelloParams{ProtocolVersion: "1"}}, {"reeve.describe", nil}, {"reeve.exec.prepare", map[string]any{"cmd": "go test", "cwd": "home://src"}}, {"reeve.jobs.list", nil}, {"reeve.transfer.status", map[string]any{"txId": "t-1"}}} {
		if resp := idemRPC(t, ts.ctl, c.method, c.params); resp.Error != nil && strings.HasPrefix(errorReason(resp.Error), "idempotency_") {
			t.Fatalf("%s: %+v", c.method, resp.Error)
		}
	}
	// A daemon with no store to keep a record in still reads the key: a
	// keyless call is refused for the key, a keyed one is not served.
	_, bare := newServer(t)
	wantReason(t, idemRPC(t, bare, "reeve.exec.run", map[string]any{"planId": "p-1"}), wire.CodeInvalidParams, "idempotency_key_required")
	wantReason(t, idemRPC(t, bare, "reeve.exec.run", map[string]any{"planId": "p-1"}, "k-required-0002"), wire.CodeMethodNotFound, "method_not_found")
}

// A key is 8 to 128 visible ASCII characters: anything else is
// idempotency_key_invalid, and the bounds are inclusive.
func TestIdempotencyKeyIsValidated(t *testing.T) {
	ts := newExecServer(t, onRisk(), &fakeRunner{}, time.Minute)
	body := idemBody(t, "reeve.exec.run", map[string]any{"planId": "p-x"})
	for _, bad := range []string{"abcdefg", "abc", strings.Repeat("k", 129), "abcd\tefgh", "abcd efgh", "café1234", "abcdefg\x7f", " abcedfg"} {
		e := wantReason(t, idemRaw(t, ts.ctl, body, bad), wire.CodeInvalidParams, "idempotency_key_invalid")
		if !strings.Contains(e.Message, "8") || !strings.Contains(e.Message, "128") {
			t.Fatalf("message %q does not state the bounds", e.Message)
		}
	}
	// The header twice is not one key.
	r := httptest.NewRequest(http.MethodPost, "/v1/rpc", bytes.NewReader(body))
	r.Header.Add("Idempotency-Key", "k-aaaaaaaa")
	r.Header.Add("Idempotency-Key", "k-bbbbbbbb")
	rec := httptest.NewRecorder()
	ts.ctl.ServeHTTP(rec, r)
	var resp wire.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	wantReason(t, &resp, wire.CodeInvalidParams, "idempotency_key_invalid")
	// At the bounds the key is taken: the handler's own refusal follows.
	for _, good := range []string{"abcdefgh", strings.Repeat("k", 128), "k-0123456789abcdef"} {
		if e := wantError(t, idemRaw(t, ts.ctl, body, good), nil); e.Data.Reason != "invalid_params" || !strings.Contains(e.Message, "unknown plan") {
			t.Fatalf("key %q: %+v", good, e)
		}
	}
	// A body that cannot be canonicalized (an integer beyond 2^53) is
	// refused before anything is hashed (PROTOCOL section 5).
	e := wantError(t, idemRPC(t, ts.ctl, "reeve.exec.run", json.RawMessage(`{"planId":"p-x","n":9007199254740993}`), "k-canonical-001"), nil)
	if e.Code != wire.CodeInvalidParams || !strings.Contains(e.Message, "canonical") {
		t.Fatalf("%+v", e)
	}
}

// The same key and the same body answer the original result: the same job,
// the runner once, one job in the store, no new audit row, and nothing of
// the second request reached the job machinery. The body is compared in
// its canonical form, so another encoding of it is the same body.
func TestExecRunReplaysTheOriginalJobForTheSameKeyAndBody(t *testing.T) {
	fr := &fakeRunner{result: exec.Result{ExitCode: 0}}
	ts := newExecServer(t, onRisk(), fr, time.Minute)
	p := prepareOK(t, ts, map[string]any{"cmd": "go test", "cwd": "home://src"})
	params := map[string]any{"planId": p.PlanID}
	first := idemRPC(t, ts.ctl, "reeve.exec.run", params, "k-replay-0001")
	raw := okResult(t, first)
	j := jobOf(t, first)
	waitTerminal(t, ts, j.JobID)
	rows := len(auditRows(t, ts.home))
	second := idemRPC(t, ts.ctl, "reeve.exec.run", params, "k-replay-0001")
	if again := okResult(t, second); !bytes.Equal(raw, again) {
		t.Fatalf("the replay differs from the original:\n%s\n%s", raw, again)
	}
	// Another encoding of the same body: whitespace and member order are
	// not the body (JCS, section 5).
	other := fmt.Sprintf(`{"id":"t-1","method":"reeve.exec.run", "params":{"planId":%q}, "jsonrpc":"2.0"}`, p.PlanID)
	if again := okResult(t, idemRaw(t, ts.ctl, []byte(other), "k-replay-0001")); !bytes.Equal(raw, again) {
		t.Fatalf("the same body in another encoding was not replayed: %s", again)
	}
	if fr.calls != 1 {
		t.Fatalf("the runner ran %d times", fr.calls)
	}
	if js, _ := ts.s.opt.Jobs.Jobs(""); len(js) != 1 {
		t.Fatalf("%d jobs stored, want 1", len(js))
	}
	if n := len(auditRows(t, ts.home)); n != rows {
		t.Fatalf("%d audit rows after the replay, %d before", n, rows)
	}
	// A fresh key is a fresh request: a second job.
	j2 := jobOf(t, idemRPC(t, ts.ctl, "reeve.exec.run", params, "k-replay-0002"))
	if j2.JobID == j.JobID {
		t.Fatal("another key replayed the first job")
	}
	waitTerminal(t, ts, j2.JobID)
	if fr.calls != 2 {
		t.Fatalf("the runner ran %d times, want 2", fr.calls)
	}
}

// The same key for another body is -32602 idempotency_conflict: the second
// body never runs, and the key stays the first body's.
func TestTheSameKeyForAnotherBodyIsAConflict(t *testing.T) {
	fr := &fakeRunner{result: exec.Result{ExitCode: 0}}
	ts := newExecServer(t, onRisk(), fr, time.Minute)
	p1 := prepareOK(t, ts, map[string]any{"cmd": "go test", "cwd": "home://src"})
	p2 := prepareOK(t, ts, map[string]any{"cmd": "go test", "cwd": "home://src"})
	j := jobOf(t, idemRPC(t, ts.ctl, "reeve.exec.run", map[string]any{"planId": p1.PlanID}, "k-conflict-0001"))
	waitTerminal(t, ts, j.JobID)
	e := wantReason(t, idemRPC(t, ts.ctl, "reeve.exec.run", map[string]any{"planId": p2.PlanID}, "k-conflict-0001"), wire.CodeInvalidParams, "idempotency_conflict")
	if !strings.Contains(e.Message, "Idempotency-Key") {
		t.Fatalf("message %q", e.Message)
	}
	if fr.calls != 1 {
		t.Fatalf("the runner ran %d times", fr.calls)
	}
	if js, _ := ts.s.opt.Jobs.Jobs(""); len(js) != 1 {
		t.Fatalf("%d jobs stored, want 1", len(js))
	}
	// The key still answers its first body.
	if again := jobOf(t, idemRPC(t, ts.ctl, "reeve.exec.run", map[string]any{"planId": p1.PlanID}, "k-conflict-0001")); again.JobID != j.JobID {
		t.Fatalf("the first body no longer replays: %s vs %s", again.JobID, j.JobID)
	}
	// A conflict is not stored for: the second body under its own key runs.
	waitTerminal(t, ts, jobOf(t, idemRPC(t, ts.ctl, "reeve.exec.run", map[string]any{"planId": p2.PlanID}, "k-conflict-0002")).JobID)
	if fr.calls != 2 {
		t.Fatalf("the runner ran %d times, want 2", fr.calls)
	}
}

// A key is scoped to the method and the principal (PROTOCOL section 5):
// the same key and body from the owner and from a paired peer are two
// records, two jobs, two runs; and the peer's conflict is the peer's own.
func TestIdempotencyIsScopedToThePrincipal(t *testing.T) {
	fa := &fakeAdapter{name: "fake", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newDelegateServer(t, surfaceResolver{subject: "ed19:bbbb", surfaces: []string{policy.SurfaceDelegate}}, delegateRules(), fa, nil)
	params := map[string]any{"task": "add a file", "agent": "fake"}
	owner := jobOf(t, idemRPC(t, ts.ctl, "reeve.delegate", params, "k-scope-0001"))
	paired := jobOf(t, idemRPC(t, ts.h, "reeve.delegate", params, "k-scope-0001"))
	if paired.JobID == owner.JobID {
		t.Fatalf("the peer's request replayed the owner's job %s", owner.JobID)
	}
	// The key is the peer's too now: another body from the peer conflicts
	// with the peer's own first body.
	wantReason(t, idemRPC(t, ts.h, "reeve.delegate", map[string]any{"task": "another file", "agent": "fake"}, "k-scope-0001"), wire.CodeInvalidParams, "idempotency_conflict")
	// And each principal still replays their own job.
	for _, c := range []struct {
		h http.Handler
		j wire.Job
	}{{ts.ctl, owner}, {ts.h, paired}} {
		if again := jobOf(t, idemRPC(t, c.h, "reeve.delegate", params, "k-scope-0001")); again.JobID != c.j.JobID {
			t.Fatalf("replay gave %s, want %s", again.JobID, c.j.JobID)
		}
	}
	// Two jobs, two runs, and the replays ran nothing.
	for _, j := range []wire.Job{owner, paired} {
		if j = waitTerminal(t, ts, j.JobID); j.State != wire.JobCompleted {
			t.Fatalf("job %s: %s", j.JobID, j.State)
		}
	}
	if n := fa.started(); n != 2 {
		t.Fatalf("the agent started %d times, want 2", n)
	}
	if js, _ := ts.s.opt.Jobs.Jobs(""); len(js) != 2 {
		t.Fatalf("%d jobs stored, want 2", len(js))
	}
}

// An error is not cached under the key: a policy denial today leaves the
// key free, and the same request runs once the policy allows it. From then
// on the key answers the job it created. An invalid request frees the key
// the same way.
func TestAnErrorIsNotCachedUnderTheKey(t *testing.T) {
	fa := &fakeAdapter{name: "fake", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	r := delegateRules()
	r.DelegateAllow = []string{"other"}
	ts := newDelegateServer(t, identity.Chain{}, r, fa, nil)
	params := map[string]any{"task": "add a file", "agent": "fake"}
	e := wantReason(t, idemRPC(t, ts.ctl, "reeve.delegate", params, "k-error-0001"), wire.CodePolicyDenied, "policy_denied")
	if e.Data.Rule == "" || fa.started() != 0 {
		t.Fatalf("denial %+v, agent started %d times", e, fa.started())
	}
	ts.s.opt.Policy = policy.New(delegateRules())
	ran := idemRPC(t, ts.ctl, "reeve.delegate", params, "k-error-0001")
	j := jobOf(t, ran)
	if j.JobID == "" {
		t.Fatalf("the denial was answered again instead of the request running: %+v", ran)
	}
	if again := jobOf(t, idemRPC(t, ts.ctl, "reeve.delegate", params, "k-error-0001")); again.JobID != j.JobID {
		t.Fatalf("after the run the key answered %s, want %s", again.JobID, j.JobID)
	}
	waitTerminal(t, ts, j.JobID)
	if n := fa.started(); n != 1 {
		t.Fatalf("the agent started %d times, want 1", n)
	}
	// An invalid request is not cached either: the key is free again.
	ts2 := newExecServer(t, onRisk(), &fakeRunner{}, time.Minute)
	wantError(t, idemRPC(t, ts2.ctl, "reeve.exec.run", map[string]any{"planId": "p-nope"}, "k-error-0002"), nil)
	if e := wantError(t, idemRPC(t, ts2.ctl, "reeve.exec.run", map[string]any{"planId": "p-other"}, "k-error-0002"), nil); strings.HasPrefix(errorReason(e), "idempotency_") {
		t.Fatalf("an unknown plan left the key held: %+v", e)
	}
}

// gatingAdapter is the fake agent whose Detect blocks until the test lets
// it go: a delegate call held inside its handler.
type gatingAdapter struct {
	fakeAdapter
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (g *gatingAdapter) Detect(ctx context.Context, _ agents.Env) (agents.Status, error) {
	g.once.Do(func() { close(g.entered) })
	select {
	case <-g.release:
	case <-ctx.Done():
	}
	return g.status, nil
}

func newGatingAdapter() *gatingAdapter {
	return &gatingAdapter{
		fakeAdapter: fakeAdapter{name: "fake", status: agents.Status{Installed: true, Auth: agents.AuthReady}},
		entered:     make(chan struct{}), release: make(chan struct{}),
	}
}

// A request with a key that is in flight waits for the first one and
// answers its result: one job, one run, byte for byte the first answer.
func TestARequestWithAKeyInFlightWaitsForTheFirst(t *testing.T) {
	ga := newGatingAdapter()
	ts := newDelegateServer(t, identity.Chain{}, delegateRules(), ga, nil)
	params := map[string]any{"task": "add a file", "agent": "fake"}
	first := make(chan *wire.Response, 1)
	go func() { first <- idemRPC(t, ts.ctl, "reeve.delegate", params, "k-inflight-001") }()
	select {
	case <-ga.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the first request never reached the agent")
	}
	second := make(chan *wire.Response, 1)
	go func() { second <- idemRPC(t, ts.ctl, "reeve.delegate", params, "k-inflight-001") }()
	select {
	case resp := <-second:
		t.Fatalf("the second request answered while the first was in flight: %+v", resp)
	case <-time.After(300 * time.Millisecond):
	}
	close(ga.release)
	r1, r2 := <-first, <-second
	j1, j2 := jobOf(t, r1), jobOf(t, r2)
	if j1.JobID == "" || j1.JobID != j2.JobID {
		t.Fatalf("first %s, second %s", j1.JobID, j2.JobID)
	}
	if a, b := okResult(t, r1), okResult(t, r2); !bytes.Equal(a, b) {
		t.Fatalf("the waiter's answer differs from the first's:\n%s\n%s", a, b)
	}
	waitTerminal(t, ts, j1.JobID)
	if n := ga.started(); n != 1 {
		t.Fatalf("the agent started %d times, want 1", n)
	}
	if js, _ := ts.s.opt.Jobs.Jobs(""); len(js) != 1 {
		t.Fatalf("%d jobs stored, want 1", len(js))
	}
}

// A waiter's patience is the request's _meta.timeoutSec: a waiter that ran
// out of it while the first request is still in flight answers
// idempotency_inflight and nothing else changes; the first one finishes,
// and the key answers it from then on.
func TestAWaiterGivesUpAtItsTimeoutSec(t *testing.T) {
	ga := newGatingAdapter()
	ts := newDelegateServer(t, identity.Chain{}, delegateRules(), ga, nil)
	params := map[string]any{"task": "add a file", "agent": "fake", "_meta": map[string]any{"timeoutSec": 1}}
	first := make(chan *wire.Response, 1)
	go func() { first <- idemRPC(t, ts.ctl, "reeve.delegate", params, "k-inflight-002") }()
	select {
	case <-ga.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the first request never reached the agent")
	}
	began := time.Now()
	e := wantReason(t, idemRPC(t, ts.ctl, "reeve.delegate", params, "k-inflight-002"), wire.CodeIdempotencyInflight, "idempotency_inflight")
	if took := time.Since(began); took < 900*time.Millisecond || took > 4*time.Second {
		t.Fatalf("the waiter gave up after %v, want about 1 s", took)
	}
	if !strings.Contains(e.Message, "in flight") || !strings.Contains(e.Message, "Idempotency-Key") {
		t.Fatalf("message %q", e.Message)
	}
	close(ga.release)
	j := jobOf(t, <-first)
	waitTerminal(t, ts, j.JobID)
	if again := jobOf(t, idemRPC(t, ts.ctl, "reeve.delegate", params, "k-inflight-002")); again.JobID != j.JobID {
		t.Fatalf("after the first finished the key answered %s, want %s", again.JobID, j.JobID)
	}
	if n := ga.started(); n != 1 {
		t.Fatalf("the agent started %d times, want 1", n)
	}
}

// The daemon's own MCP face calls its methods in process, behind the
// dispatcher's gate: the exec tool needs no key and reserves none.
func TestTheInProcessFaceNeedsNoIdempotencyKey(t *testing.T) {
	fr := &fakeRunner{result: exec.Result{ExitCode: 0}}
	ts := newExecServer(t, onRisk(), fr, time.Minute)
	cs := mcpClient(t, ts.ctl)
	_, raw, _ := callTool(t, cs, "exec", map[string]any{"target": "win11-pro", "cmd": "go test", "cwd": "home://src"})
	// The tool answers the Job itself when the plan needs no approval.
	var j wire.Job
	if err := json.Unmarshal(raw, &j); err != nil || j.JobID == "" {
		t.Fatalf("exec over the face: %s (%v)", raw, err)
	}
	if j = waitTerminal(t, ts, j.JobID); j.State != wire.JobCompleted {
		t.Fatalf("%s", j.State)
	}
	if n := len(readIdempotencyBucket(t, ts)); n != 0 {
		t.Fatalf("the face reserved %d idempotency records", n)
	}
}

// The record under a key is the scope's digest and the body's hash and
// nothing else: a task text in the params is not in the bucket, as key or
// as value, nor is the key as sent; the hash is sha256(JCS(params)) as the
// protocol spells it.
func TestTheIdempotencyRecordHoldsTheBodysHashAndNeverTheBody(t *testing.T) {
	fa := &fakeAdapter{name: "fake", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newDelegateServer(t, identity.Chain{}, delegateRules(), fa, nil)
	const sentinel = "SENTINEL-task-text-9c1a7f04"
	params := map[string]any{"task": sentinel, "agent": "fake"}
	j := jobOf(t, idemRPC(t, ts.ctl, "reeve.delegate", params, "k-sentinel-01"))
	waitTerminal(t, ts, j.JobID)
	recs := readIdempotencyBucket(t, ts)
	if len(recs) != 1 {
		t.Fatalf("%d records, want 1", len(recs))
	}
	rec := recs[0]
	if want := idemScope("reeve.delegate", identity.Owner, "k-sentinel-01"); !bytes.Equal(rec.key, want) {
		t.Fatalf("the record is keyed %x, want the scope's digest %x", rec.key, want)
	}
	var envelope struct {
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(idemBody(t, "reeve.delegate", params), &envelope); err != nil {
		t.Fatal(err)
	}
	canon, err := wire.CanonicalJSON(envelope.Params)
	if err != nil {
		t.Fatal(err)
	}
	var r jobs.IdemRecord
	if err := json.Unmarshal(rec.value, &r); err != nil {
		t.Fatal(err)
	}
	if r.BodyHash != wire.HashBytes(canon) || r.State != jobs.IdemDone || !bytes.Contains(r.Result, []byte(j.JobID)) {
		t.Fatalf("record %+v, want hash %s", r, wire.HashBytes(canon))
	}
	if bytes.Contains(rec.value, []byte(sentinel)) || bytes.Contains(rec.key, []byte(sentinel)) || bytes.Contains(rec.value, []byte("k-sentinel-01")) {
		t.Fatal("the bucket holds the task text or the key as sent")
	}
}

// Through the real client over HTTP: rpcclient mints a key per Call, so two
// Calls are two jobs, and CallWithKey with one key is one job answered twice.
func TestRpcClientReplaysThroughTheRealDaemon(t *testing.T) {
	fr := &fakeRunner{result: exec.Result{ExitCode: 0}}
	ts := newExecServer(t, onRisk(), fr, time.Minute)
	srv := httptest.NewServer(ts.ctl)
	t.Cleanup(srv.Close)
	c, err := rpcclient.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var plan wire.Plan
	if err := c.Call(ctx, "reeve.exec.prepare", map[string]any{"cmd": "go test", "cwd": "home://src"}, &plan); err != nil {
		t.Fatal(err)
	}
	key, err := rpcclient.NewIdempotencyKey()
	if err != nil {
		t.Fatal(err)
	}
	var a, b, d wire.Job
	if err := c.CallWithKey(ctx, key, "reeve.exec.run", map[string]any{"planId": plan.PlanID}, &a); err != nil {
		t.Fatal(err)
	}
	if err := c.CallWithKey(ctx, key, "reeve.exec.run", map[string]any{"planId": plan.PlanID}, &b); err != nil {
		t.Fatal(err)
	}
	if a.JobID == "" || a.JobID != b.JobID {
		t.Fatalf("CallWithKey answered %s then %s", a.JobID, b.JobID)
	}
	if err := c.Call(ctx, "reeve.exec.run", map[string]any{"planId": plan.PlanID}, &d); err != nil {
		t.Fatal(err)
	}
	if d.JobID == a.JobID {
		t.Fatal("Call reused a key")
	}
	waitTerminal(t, ts, a.JobID)
	waitTerminal(t, ts, d.JobID)
	if fr.calls != 2 {
		t.Fatalf("the runner ran %d times, want 2", fr.calls)
	}
}

// The client's list of the methods is the daemon's: a method on one and
// not the other would send a key the daemon never reads, or ask for a key
// the client never sends. The spec names four.
func TestTheClientAndTheDaemonAgreeOnTheMutatingMethods(t *testing.T) {
	if strings.Join(rpcclient.IdempotentMethods, ",") != strings.Join(idempotentMethods, ",") {
		t.Fatalf("client %v, daemon %v", rpcclient.IdempotentMethods, idempotentMethods)
	}
	if len(idempotentMethods) != 4 {
		t.Fatalf("the spec names four methods: %v", idempotentMethods)
	}
}

// kv is one raw record of the bucket.
type kv struct{ key, value []byte }

// readIdempotencyBucket closes the daemon's store and reads the
// idempotency bucket of state.db as it is on disk, raw: the proof that
// nothing but digests and hashes is in it.
func readIdempotencyBucket(t *testing.T, ts execSrv) []kv {
	t.Helper()
	if err := ts.s.opt.Jobs.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := bolt.Open(filepath.Join(ts.home, "state.db"), 0o600, &bolt.Options{ReadOnly: true, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var out []kv
	if err := db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("idempotency"))
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			out = append(out, kv{key: bytes.Clone(k), value: bytes.Clone(v)})
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(filepath.Join(ts.home, "state.db")); err != nil || st.Size() == 0 {
		t.Fatalf("state.db: %v", err)
	}
	return out
}
