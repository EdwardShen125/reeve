package daemon

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// fetchRules is a node policy that lets a fetch land under home://inbox
// with the given egress rule.
func fetchRules(egress string) policy.Rules {
	return policy.Rules{Repos: []string{"home://inbox/*"}, CommandsAllow: []string{"go *"}, MaxSec: 3600, Egress: egress, ExecApproval: "on-risk"}
}

// newFetchSrv is a daemon with a home, a job store and an audit chain,
// whose policy is built around the egress rule; the transfer limits come
// from the config, as for any transfer.
func newFetchSrv(t *testing.T, r identity.Resolver, egress string, opt func(*config.Config)) xferSrv {
	t.Helper()
	x := newXferSrv(t, r, opt)
	x.s.opt.Policy = policy.New(fetchRules(egress))
	return x
}

// asExecSrv is the daemon as the exec tests' fixture, so their job helpers
// (getJob, waitTerminal, events) read the same store.
func (x xferSrv) asExecSrv() execSrv {
	return execSrv{testSrv: testSrv{s: x.s, h: x.h, ctl: x.ctl, pub: x.key.Public().(ed25519.PublicKey), priv: x.key}, home: x.home}
}

// fetchRPC is reeve.transfer.fetch over the given face, answering the Job.
func fetchRPC(t *testing.T, h http.Handler, url, dest, sum string) (wire.Job, *wire.Error) {
	t.Helper()
	_, resp := rpc(t, h, "", "reeve.transfer.fetch", map[string]any{"target": "target", "url": url, "dest": dest, "sha256": sum}, nil)
	if resp.Error != nil {
		return wire.Job{}, resp.Error
	}
	var j wire.Job
	if err := resultInto(t, resp, &j); err != nil {
		t.Fatal(err)
	}
	return j, nil
}

func mustFetch(t *testing.T, h http.Handler, url, dest, sum string) wire.Job {
	t.Helper()
	j, e := fetchRPC(t, h, url, dest, sum)
	if e != nil {
		t.Fatalf("fetch: %+v", e)
	}
	return j
}

// fileServer serves body on every path and counts the requests.
func fileServer(t *testing.T, body []byte) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// statusServer answers every request with the status.
func statusServer(t *testing.T, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// slowServer serves n bytes, flushes them, then holds the request open
// until the client goes away.
func slowServer(t *testing.T, n int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("x"), n))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	return srv
}

// redirectServer answers /hop/N with a 302 to /hop/N-1 and serves body at
// /hop/0: N redirections in all.
func redirectServer(t *testing.T, body []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/hop/"))
		if err != nil || n < 0 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if n > 0 {
			http.Redirect(w, r, fmt.Sprintf("/hop/%d", n-1), http.StatusFound)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// inboxFiles lists the files under $HOME/inbox: the destination directory
// of the tests' fetches, empty when it was never created.
func inboxFiles(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(homePath(t, "inbox"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// lastPhase is the job's terminal job.phase payload.
func lastPhase(t *testing.T, x xferSrv, jobID string) map[string]any {
	t.Helper()
	evs := events(t, x.asExecSrv(), jobID)
	for i := len(evs) - 1; i >= 0; i-- {
		if evs[i].Kind != wire.EvJobPhase {
			continue
		}
		var pp map[string]any
		if err := json.Unmarshal(evs[i].Payload, &pp); err != nil {
			t.Fatal(err)
		}
		return pp
	}
	t.Fatalf("job %s has no job.phase event", jobID)
	return nil
}

// eventKinds is the job's event kinds in order.
func eventKinds(t *testing.T, x xferSrv, jobID string) []string {
	t.Helper()
	var kinds []string
	for _, e := range events(t, x.asExecSrv(), jobID) {
		kinds = append(kinds, e.Kind)
	}
	return kinds
}

// fetchAuditRows is the audit chain's transfer rows of the fetch op.
func fetchAuditRows(t *testing.T, x xferSrv) []audit.Row {
	t.Helper()
	var out []audit.Row
	for _, r := range auditRows(t, x.home) {
		if r.Kind == "transfer" && r.Op == "fetch" {
			out = append(out, r)
		}
	}
	return out
}

// pendingFetchRequest is the job's one pending approval request.
func pendingFetchRequest(t *testing.T, x xferSrv, jobID string) wire.ApprovalRequest {
	t.Helper()
	_, resp := rpc(t, x.ctl, "", "reeve.approvals.list", map[string]any{"jobId": jobID}, nil)
	var list []struct {
		Request wire.ApprovalRequest `json:"request"`
		Decided bool                 `json:"decided"`
	}
	if err := json.Unmarshal(okResult(t, resp), &list); err != nil || len(list) != 1 || list[0].Decided {
		t.Fatalf("approvals %v", resp.Result)
	}
	return list[0].Request
}

func decideFetch(t *testing.T, x xferSrv, jobID, requestID, option string) {
	t.Helper()
	_, resp := rpc(t, x.ctl, "", "reeve.approvals.decide", map[string]any{"jobId": jobID, "requestId": requestID, "outcome": wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: option}}, nil)
	if e := resp.Error; e != nil {
		t.Fatalf("decide: %+v", e)
	}
}

// A fetch with egress allowed lands the bytes at dest, lists the artifact
// with its size and sha256, says bytes and dest in the summary, and writes
// the audit row.
func TestFetchCompletesAndLandsTheBytes(t *testing.T) {
	body := []byte("hello, fetch\n")
	srv, hits := fileServer(t, body)
	x := newFetchSrv(t, surfaceResolver{}, config.EgressAllow, nil)
	dest := "home://inbox/x.tar"

	j := mustFetch(t, x.ctl, srv.URL+"/x.tar", dest, digestOfBytes(body))
	if j.JobID == "" || j.Op != wire.OpTransferFetch || j.Target != "target" || j.PlanID == "" || j.State != wire.JobSubmitted || j.Principal != identity.Owner.Subject {
		t.Fatalf("job %+v", j)
	}
	sp, ok, err := x.s.opt.Jobs.Plan(j.PlanID)
	if err != nil || !ok {
		t.Fatalf("plan %s: %v", j.PlanID, err)
	}
	if got := sp.Plan.Transfer; got == nil || got.Direction != wire.OpTransferFetch || got.URL != srv.URL+"/x.tar" || got.Dest != dest || got.SHA256 != digestOfBytes(body) {
		t.Fatalf("stored plan %+v", sp.Plan)
	}
	if sp.Plan.NeedsApproval || sp.Plan.Hash == "" {
		t.Fatalf("stored plan %+v", sp.Plan)
	}
	got := waitTerminal(t, x.asExecSrv(), j.JobID)
	if got.State != wire.JobCompleted {
		t.Fatalf("job ended %s: %s", got.State, lastPhase(t, x, j.JobID)["reason"])
	}
	b, err := os.ReadFile(homePath(t, "inbox/x.tar"))
	if err != nil || !bytes.Equal(b, body) {
		t.Fatalf("dest: %v %q", err, b)
	}
	if runtime.GOOS != "windows" {
		// Created as any downloaded file is, not group- or world-writable.
		if info, err := os.Stat(homePath(t, "inbox/x.tar")); err != nil || info.Mode().Perm()&0o722 != 0o600 {
			t.Fatalf("mode %v %v", info, err)
		}
	}
	want := wire.Artifact{Name: dest, Size: int64(len(body)), SHA256: digestOfBytes(body)}
	if !slices.Equal(got.Artifacts, []wire.Artifact{want}) {
		t.Fatalf("artifacts %+v", got.Artifacts)
	}
	pp := lastPhase(t, x, j.JobID)
	if pp["phase"] != wire.JobCompleted || pp["bytes"] != float64(len(body)) || pp["dest"] != dest {
		t.Fatalf("summary %v", pp)
	}
	kinds := eventKinds(t, x, j.JobID)
	wantKinds := []string{wire.EvJobPhase, wire.EvJobPhase, wire.EvArtifactCreated, wire.EvJobPhase}
	if !slices.Equal(kinds, wantKinds) {
		t.Fatalf("events %v", kinds)
	}
	if evs := events(t, x.asExecSrv(), j.JobID); evs[1].Payload == nil || !strings.Contains(string(evs[1].Payload), `"phase":"working"`) {
		t.Fatalf("working event %s", evs[1].Payload)
	}
	rows := fetchAuditRows(t, x)
	if len(rows) != 1 || rows[0].Outcome != "ok" || rows[0].Rule != "" || !strings.Contains(rows[0].Detail, dest) {
		t.Fatalf("audit %+v", rows)
	}
	if hits.Load() != 1 {
		t.Fatalf("server hits %d", hits.Load())
	}
	if files := inboxFiles(t); !slices.Equal(files, []string{"x.tar"}) {
		t.Fatalf("inbox %v", files)
	}
}

// The bytes are verified against the plan's sha256 before anything lands: a
// mismatch fails the job and leaves neither dest nor the partial file.
func TestFetchHashMismatchFailsAndLeavesNothing(t *testing.T) {
	srv, _ := fileServer(t, []byte("the bytes"))
	x := newFetchSrv(t, surfaceResolver{}, config.EgressAllow, nil)
	j := mustFetch(t, x.ctl, srv.URL+"/x.tar", "home://inbox/x.tar", "sha256:"+strings.Repeat("ab", 32))
	got := waitTerminal(t, x.asExecSrv(), j.JobID)
	if got.State != wire.JobFailed || lastPhase(t, x, j.JobID)["reason"] != "fetch_hash" {
		t.Fatalf("job ended %s: %v", got.State, lastPhase(t, x, j.JobID))
	}
	if got.Artifacts != nil {
		t.Fatalf("a failed fetch lists artifacts %+v", got.Artifacts)
	}
	if files := inboxFiles(t); len(files) != 0 {
		t.Fatalf("inbox %v", files)
	}
	if rows := fetchAuditRows(t, x); len(rows) != 1 || rows[0].Outcome != "failed" || rows[0].Rule != "fetch_hash" {
		t.Fatalf("audit %+v", rows)
	}
}

// A non-200 status fails the job with fetch_http, and the summary names
// the status; nothing is left behind.
func TestFetchNon200FailsWithTheStatus(t *testing.T) {
	srv := statusServer(t, http.StatusNotFound)
	x := newFetchSrv(t, surfaceResolver{}, config.EgressAllow, nil)
	j := mustFetch(t, x.ctl, srv.URL+"/x.tar", "home://inbox/x.tar", "sha256:"+strings.Repeat("ab", 32))
	got := waitTerminal(t, x.asExecSrv(), j.JobID)
	pp := lastPhase(t, x, j.JobID)
	if got.State != wire.JobFailed || pp["reason"] != "fetch_http" || !strings.Contains(fmt.Sprint(pp["detail"]), "404") {
		t.Fatalf("job ended %s: %v", got.State, pp)
	}
	if files := inboxFiles(t); len(files) != 0 {
		t.Fatalf("inbox %v", files)
	}
}

// A body over policy.transfer.maxFileBytes is cut off: the job fails with
// fetch_too_large and the partial file is removed.
func TestFetchOverMaxFileBytesFailsAndRemovesThePartial(t *testing.T) {
	srv, _ := fileServer(t, []byte("0123456789abcdefghij"))
	x := newFetchSrv(t, surfaceResolver{}, config.EgressAllow, func(c *config.Config) { c.Policy.Transfer.MaxFileBytes = 8 })
	j := mustFetch(t, x.ctl, srv.URL+"/x.tar", "home://inbox/x.tar", "sha256:"+strings.Repeat("ab", 32))
	got := waitTerminal(t, x.asExecSrv(), j.JobID)
	if got.State != wire.JobFailed || lastPhase(t, x, j.JobID)["reason"] != "fetch_too_large" {
		t.Fatalf("job ended %s: %v", got.State, lastPhase(t, x, j.JobID))
	}
	if files := inboxFiles(t); len(files) != 0 {
		t.Fatalf("inbox %v", files)
	}
}

// An existing file at dest is never overwritten: the job fails with
// dest_exists and the file is as it was.
func TestFetchRefusesAnExistingDest(t *testing.T) {
	srv, hits := fileServer(t, []byte("new"))
	x := newFetchSrv(t, surfaceResolver{}, config.EgressAllow, nil)
	writeHome(t, "inbox/x.tar", "old", 0o644)
	j := mustFetch(t, x.ctl, srv.URL+"/x.tar", "home://inbox/x.tar", digestOfBytes([]byte("new")))
	got := waitTerminal(t, x.asExecSrv(), j.JobID)
	if got.State != wire.JobFailed || lastPhase(t, x, j.JobID)["reason"] != "dest_exists" {
		t.Fatalf("job ended %s: %v", got.State, lastPhase(t, x, j.JobID))
	}
	if b, err := os.ReadFile(homePath(t, "inbox/x.tar")); err != nil || string(b) != "old" {
		t.Fatalf("dest %q %v", b, err)
	}
	if files := inboxFiles(t); !slices.Equal(files, []string{"x.tar"}) {
		t.Fatalf("inbox %v", files)
	}
	if hits.Load() != 0 {
		t.Fatalf("a fetch onto an existing dest downloaded %d times", hits.Load())
	}
}

// With policy.egress ask the job pauses for a human with an egress request
// whose subject is the whole transfer plan; a reject ends the job rejected,
// as it does for an exec, with nothing at dest and nothing downloaded.
func TestFetchEgressAskRejectEndsRejected(t *testing.T) {
	srv, hits := fileServer(t, []byte("hello"))
	x := newFetchSrv(t, surfaceResolver{}, config.EgressAsk, nil)
	dest := "home://inbox/x.tar"
	j := mustFetch(t, x.ctl, srv.URL+"/x.tar", dest, digestOfBytes([]byte("hello")))
	paused := waitState(t, x.asExecSrv(), j.JobID, wire.JobAuthRequired)
	if paused.Phase != "" {
		t.Fatalf("a job paused for a human carries phase %q", paused.Phase)
	}
	req := pendingFetchRequest(t, x, j.JobID)
	if req.Kind != "egress" || req.PlanID != j.PlanID || req.Title == "" {
		t.Fatalf("request %+v", req)
	}
	if len(req.Options) != 2 || req.Options[0].OptionID != "allow-once" || req.Options[0].Kind != wire.ApprovalKindAllowOnce || req.Options[1].OptionID != "reject-once" || req.Options[1].Kind != wire.ApprovalKindRejectOnce {
		t.Fatalf("options %+v", req.Options)
	}
	var subject map[string]any
	if err := json.Unmarshal(req.Subject, &subject); err != nil {
		t.Fatal(err)
	}
	if subject["url"] != srv.URL+"/x.tar" || subject["dest"] != dest || subject["sha256"] != digestOfBytes([]byte("hello")) {
		t.Fatalf("subject %s", req.Subject)
	}
	if hits.Load() != 0 {
		t.Fatal("the bytes were downloaded before approval")
	}
	if kinds := eventKinds(t, x, j.JobID); !slices.Contains(kinds, wire.EvApprovalRequested) {
		t.Fatalf("events %v", kinds)
	}

	decideFetch(t, x, j.JobID, req.RequestID, "reject-once")
	got := waitTerminal(t, x.asExecSrv(), j.JobID)
	if got.State != wire.JobRejected || lastPhase(t, x, j.JobID)["reason"] != "rejected" {
		t.Fatalf("job ended %s: %v", got.State, lastPhase(t, x, j.JobID))
	}
	if evs := events(t, x.asExecSrv(), j.JobID); len(evs) == 0 || evs[len(evs)-1].Kind != wire.EvJobPhase {
		t.Fatalf("the terminal event is not last: %+v", evs)
	}
	if hits.Load() != 0 || len(inboxFiles(t)) != 0 {
		t.Fatalf("hits %d, inbox %v", hits.Load(), inboxFiles(t))
	}
	rows := fetchAuditRows(t, x)
	if len(rows) != 1 || rows[0].Outcome != "refused" || rows[0].Rule != "egress" {
		t.Fatalf("audit %+v", rows)
	}
}

// allow_once proceeds with the download and the job completes.
func TestFetchEgressAskAllowOnceCompletes(t *testing.T) {
	body := []byte("approved")
	srv, hits := fileServer(t, body)
	x := newFetchSrv(t, surfaceResolver{}, config.EgressAsk, nil)
	j := mustFetch(t, x.ctl, srv.URL+"/x.tar", "home://inbox/x.tar", digestOfBytes(body))
	waitState(t, x.asExecSrv(), j.JobID, wire.JobAuthRequired)
	req := pendingFetchRequest(t, x, j.JobID)
	decideFetch(t, x, j.JobID, req.RequestID, "allow-once")
	if got := waitTerminal(t, x.asExecSrv(), j.JobID); got.State != wire.JobCompleted {
		t.Fatalf("job ended %s: %v", got.State, lastPhase(t, x, j.JobID))
	}
	if b, err := os.ReadFile(homePath(t, "inbox/x.tar")); err != nil || !bytes.Equal(b, body) {
		t.Fatalf("dest %q %v", b, err)
	}
	if hits.Load() != 1 {
		t.Fatalf("server hits %d", hits.Load())
	}
}

// A paired principal with only the exec surface is refused on the transfer
// surface before anything is stored, and the refusal is audited with its
// rule; with the transfer surface it fetches.
func TestFetchSurfaceGate(t *testing.T) {
	srv, _ := fileServer(t, []byte("hello"))
	x := newFetchSrv(t, surfaceResolver{subject: "pair:ed19:aaaa", surfaces: []string{policy.SurfaceExec}}, config.EgressAllow, nil)
	_, e := fetchRPC(t, x.h, srv.URL+"/x.tar", "home://inbox/x.tar", digestOfBytes([]byte("hello")))
	// The transfer surface is the dispatcher's gate, as the exec surface is
	// for exec.*: -32002 with the rule as the reason.
	if e == nil || e.Code != wire.CodePolicyDenied || e.Data.Reason != "surface.transfer" || e.Data.Rule != "surface.transfer" {
		t.Fatalf("exec-only fetch: %+v", e)
	}
	if js, _ := x.s.opt.Jobs.Jobs(""); len(js) != 0 {
		t.Fatalf("jobs %v", js)
	}
	// The dispatcher's gate comes before any dispatch, so nothing is stored
	// and no row is written, as for exec's surface.
	if rows := fetchAuditRows(t, x); len(rows) != 0 {
		t.Fatalf("audit %+v", rows)
	}

	x = newFetchSrv(t, surfaceResolver{subject: "pair:ed19:aaaa", surfaces: []string{policy.SurfaceTransfer}}, config.EgressAllow, nil)
	j := mustFetch(t, x.h, srv.URL+"/x.tar", "home://inbox/x.tar", digestOfBytes([]byte("hello")))
	if j.Principal != "pair:ed19:aaaa" {
		t.Fatalf("job %+v", j)
	}
	if got := waitTerminal(t, x.asExecSrv(), j.JobID); got.State != wire.JobCompleted {
		t.Fatalf("job ended %s: %v", got.State, lastPhase(t, x, j.JobID))
	}
}

// The destination rule and the egress rule apply before anything is
// stored, with the rule in the error and in the audit row.
func TestFetchPolicyDenials(t *testing.T) {
	srv, _ := fileServer(t, []byte("hello"))
	sum := digestOfBytes([]byte("hello"))
	x := newFetchSrv(t, surfaceResolver{}, config.EgressAllow, nil)
	_, e := fetchRPC(t, x.ctl, srv.URL+"/x.tar", "home://private/x.tar", sum)
	if e == nil || e.Code != wire.CodePolicyDenied || e.Data.Rule != "repos.allow" {
		t.Fatalf("dest outside: %+v", e)
	}
	x = newFetchSrv(t, surfaceResolver{}, config.EgressDeny, nil)
	_, e = fetchRPC(t, x.ctl, srv.URL+"/x.tar", "home://inbox/x.tar", sum)
	if e == nil || e.Code != wire.CodePolicyDenied || e.Data.Rule != "egress" {
		t.Fatalf("egress deny: %+v", e)
	}
	if js, _ := x.s.opt.Jobs.Jobs(""); len(js) != 0 {
		t.Fatalf("jobs %v", js)
	}
	if rows := fetchAuditRows(t, x); len(rows) != 1 || rows[0].Outcome != "refused" || rows[0].Rule != "egress" {
		t.Fatalf("audit %+v", rows)
	}
}

// Every field is validated before anything is stored, each with its own
// reason; a bare hex digest is normalized to sha256:<lower hex>.
func TestFetchValidatesParams(t *testing.T) {
	srv, hits := fileServer(t, []byte("hello"))
	x := newFetchSrv(t, surfaceResolver{}, config.EgressAllow, nil)
	good := digestOfBytes([]byte("hello"))
	cases := []struct {
		name, url, dest, sum, reason string
	}{
		{"no url", "", "home://inbox/x.tar", good, "url"},
		{"scheme", "ftp://example.com/x", "home://inbox/x.tar", good, "url"},
		{"no host", "http://", "home://inbox/x.tar", good, "url"},
		{"garbage", "not a url", "home://inbox/x.tar", good, "url"},
		{"no dest", srv.URL, "", good, "dest"},
		{"tilde", srv.URL, "~/x.tar", good, "dest"},
		{"tilde bare", srv.URL, "~", good, "dest"},
		{"relative", srv.URL, "x.tar", good, "dest"},
		{"home root", srv.URL, "home://", good, "dest"},
		{"directory", srv.URL, "home://inbox/", good, "dest"},
		{"traversal", srv.URL, "home://inbox/..", good, "dest"},
		{"no sha", srv.URL, "home://inbox/x.tar", "", "sha256"},
		{"short sha", srv.URL, "home://inbox/x.tar", "sha256:ee", "sha256"},
		{"not hex", srv.URL, "home://inbox/x.tar", "sha256:" + strings.Repeat("zz", 32), "sha256"},
		{"other alg", srv.URL, "home://inbox/x.tar", "md5:" + strings.Repeat("ab", 32), "sha256"},
	}
	for _, c := range cases {
		_, e := fetchRPC(t, x.ctl, c.url, c.dest, c.sum)
		if e == nil || e.Code != wire.CodeInvalidParams || e.Data.Reason != c.reason {
			t.Errorf("%s: %+v", c.name, e)
		}
	}
	if js, _ := x.s.opt.Jobs.Jobs(""); len(js) != 0 || len(fetchAuditRows(t, x)) != 0 || hits.Load() != 0 {
		t.Fatalf("a malformed fetch stored something: jobs %v, audit %+v", js, fetchAuditRows(t, x))
	}
	// A bare digest, upper case or not, is the same digest to the plan.
	for _, spelled := range []string{strings.TrimPrefix(good, "sha256:"), strings.ToUpper(strings.TrimPrefix(good, "sha256:")), strings.ToUpper(good)} {
		j := mustFetch(t, x.ctl, srv.URL+"/x.tar", "home://inbox/x.tar", spelled)
		sp, _, _ := x.s.opt.Jobs.Plan(j.PlanID)
		if got := sp.Plan.Transfer; got == nil || got.SHA256 != good {
			t.Errorf("%s: plan carries %+v", spelled, got)
		}
		if got := waitTerminal(t, x.asExecSrv(), j.JobID); got.State != wire.JobCompleted {
			t.Errorf("%s: job ended %s: %v", spelled, got.State, lastPhase(t, x, j.JobID))
		}
		if err := os.Remove(homePath(t, "inbox/x.tar")); err != nil {
			t.Fatal(err)
		}
	}
	// An absolute dest lands where it says: the policy allows it as spelled
	// at prepare, and as the recheck spells the resolved path, home://
	// under the home.
	abs := filepath.Join(homePath(t, "abs-x.tar"))
	x.s.opt.Policy = policy.New(policy.Rules{Repos: []string{filepath.ToSlash(homePath(t, "")) + "/abs-*", "home://abs-*"}, Egress: config.EgressAllow})
	j := mustFetch(t, x.ctl, srv.URL+"/x.tar", abs, good)
	got := waitTerminal(t, x.asExecSrv(), j.JobID)
	if got.State != wire.JobCompleted {
		t.Fatalf("absolute dest: job ended %s: %v", got.State, lastPhase(t, x, j.JobID))
	}
	if len(got.Artifacts) != 1 || got.Artifacts[0].Name != abs || got.Artifacts[0].SHA256 != good {
		t.Fatalf("artifact %+v", got.Artifacts)
	}
	if b, err := os.ReadFile(abs); err != nil || string(b) != "hello" {
		t.Fatalf("abs dest %q %v", b, err)
	}
}

// jobs.cancel while the bytes stream ends the job canceled and removes the
// partial file; a download over durations.maxSec fails with timeout.
func TestFetchCancelAndTimeout(t *testing.T) {
	slow := slowServer(t, 16)
	sum := digestOfBytes([]byte("x"))
	x := newFetchSrv(t, surfaceResolver{}, config.EgressAllow, nil)
	j := mustFetch(t, x.ctl, slow.URL+"/x.tar", "home://inbox/slow.tar", sum)
	waitFor(t, "the partial file", func() bool {
		return slices.ContainsFunc(inboxFiles(t), func(n string) bool { return strings.Contains(n, ".part-"+j.JobID) })
	})
	_, resp := rpc(t, x.ctl, "", "reeve.jobs.cancel", map[string]any{"jobId": j.JobID}, nil)
	if e := resp.Error; e != nil {
		t.Fatalf("cancel: %+v", e)
	}
	got := waitTerminal(t, x.asExecSrv(), j.JobID)
	if got.State != wire.JobCanceled || lastPhase(t, x, j.JobID)["reason"] != "canceled" {
		t.Fatalf("job ended %s: %v", got.State, lastPhase(t, x, j.JobID))
	}
	if files := inboxFiles(t); len(files) != 0 {
		t.Fatalf("inbox %v", files)
	}
	if _, ok, _ := x.s.opt.Jobs.Job(j.JobID); !ok {
		t.Fatal("the job vanished")
	}
	if x.s.runs.get(j.JobID) != nil {
		t.Fatal("the run is still registered")
	}

	x = newFetchSrv(t, surfaceResolver{}, config.EgressAllow, nil)
	x.s.opt.Policy = policy.New(policy.Rules{Repos: []string{"home://inbox/*"}, MaxSec: 1, Egress: config.EgressAllow})
	j = mustFetch(t, x.ctl, slow.URL+"/x.tar", "home://inbox/slow.tar", sum)
	got = waitTerminal(t, x.asExecSrv(), j.JobID)
	if got.State != wire.JobFailed || lastPhase(t, x, j.JobID)["reason"] != "timeout" {
		t.Fatalf("job ended %s: %v", got.State, lastPhase(t, x, j.JobID))
	}
	if files := inboxFiles(t); len(files) != 0 {
		t.Fatalf("inbox %v", files)
	}
}

// Redirections: five are followed, the sixth fails the job with fetch_http,
// and nothing is left.
func TestFetchRedirects(t *testing.T) {
	body := []byte("redirected")
	srv := redirectServer(t, body)
	x := newFetchSrv(t, surfaceResolver{}, config.EgressAllow, nil)
	j := mustFetch(t, x.ctl, srv.URL+"/hop/5", "home://inbox/five.tar", digestOfBytes(body))
	if got := waitTerminal(t, x.asExecSrv(), j.JobID); got.State != wire.JobCompleted {
		t.Fatalf("five redirects: job ended %s: %v", got.State, lastPhase(t, x, j.JobID))
	}
	j = mustFetch(t, x.ctl, srv.URL+"/hop/6", "home://inbox/six.tar", digestOfBytes(body))
	got := waitTerminal(t, x.asExecSrv(), j.JobID)
	if got.State != wire.JobFailed || lastPhase(t, x, j.JobID)["reason"] != "fetch_http" {
		t.Fatalf("six redirects: job ended %s: %v", got.State, lastPhase(t, x, j.JobID))
	}
	if files := inboxFiles(t); !slices.Equal(files, []string{"five.tar"}) {
		t.Fatalf("inbox %v", files)
	}
}

// The redirect policy on its own: http to https is fine, https to http is
// refused, so is a redirect out of http(s), and the sixth redirect is one
// too many.
func TestFetchRedirectPolicy(t *testing.T) {
	get := func(s string) *http.Request {
		r, err := http.NewRequest(http.MethodGet, s, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	via := func(s string, n int) []*http.Request {
		reqs := make([]*http.Request, n)
		for i := range reqs {
			reqs[i] = get(s)
		}
		return reqs
	}
	if err := fetchRedirect(get("https://b.example/x"), via("http://a.example/x", 1)); err != nil {
		t.Fatalf("http to https: %v", err)
	}
	if err := fetchRedirect(get("http://b.example/x"), via("https://a.example/x", maxFetchRedirects)); err == nil {
		t.Fatal("https to http was followed")
	}
	// via holds every request made so far, the original included: five
	// redirects followed is the limit, the sixth is one too many.
	if err := fetchRedirect(get("http://b.example/x"), via("http://a.example/x", maxFetchRedirects)); err != nil {
		t.Fatalf("the %dth redirect: %v", maxFetchRedirects, err)
	}
	if err := fetchRedirect(get("http://b.example/x"), via("http://a.example/x", maxFetchRedirects+1)); err == nil {
		t.Fatalf("the %dth redirect was followed", maxFetchRedirects+1)
	}
	if err := fetchRedirect(get("ftp://b.example/x"), via("http://a.example/x", 1)); err == nil {
		t.Fatal("a redirect to ftp was followed")
	}
}

// The fetch tool answers the Job through the daemon's face: a Job when
// the policy allows egress, approval_required with the request when it
// asks.
func TestMCPFetchAnswersTheJobOrApprovalRequired(t *testing.T) {
	body := []byte("via mcp")
	srv, _ := fileServer(t, body)
	x := newFetchSrv(t, surfaceResolver{}, config.EgressAllow, nil)
	cs := mcpClient(t, x.ctl)
	_, raw, text := callTool(t, cs, mcpface.ToolFetch, map[string]any{"target": "target", "url": srv.URL + "/x.tar", "dest": "home://inbox/x.tar", "sha256": digestOfBytes(body)})
	var j wire.Job
	if err := json.Unmarshal(raw, &j); err != nil {
		t.Fatal(err)
	}
	if j.JobID == "" || j.Op != wire.OpTransferFetch || (j.State != wire.JobSubmitted && j.State != wire.JobWorking && j.State != wire.JobCompleted) {
		t.Fatalf("fetch: %s", text)
	}
	if got := waitTerminal(t, x.asExecSrv(), j.JobID); got.State != wire.JobCompleted {
		t.Fatalf("job ended %s: %v", got.State, lastPhase(t, x, j.JobID))
	}

	// Under the default policy (egress ask) the same call pauses for a human.
	x = newFetchSrv(t, surfaceResolver{}, config.EgressAsk, nil)
	cs = mcpClient(t, x.ctl)
	res, raw, text := callTool(t, cs, mcpface.ToolFetch, map[string]any{"target": "target", "url": srv.URL + "/x.tar", "dest": "home://inbox/y.tar", "sha256": digestOfBytes(body)})
	if res.IsError {
		t.Fatalf("fetch: %s", text)
	}
	var paused struct {
		Status  string               `json:"status"`
		JobID   string               `json:"jobId"`
		Request wire.ApprovalRequest `json:"request"`
	}
	if err := json.Unmarshal(raw, &paused); err != nil {
		t.Fatal(err)
	}
	if paused.Status != mcpface.StatusApprovalRequired || paused.JobID == "" || paused.Request.Kind != "egress" || paused.Request.RequestID == "" {
		t.Fatalf("shape %s", raw)
	}
	var subject map[string]any
	if err := json.Unmarshal(paused.Request.Subject, &subject); err != nil || subject["url"] != srv.URL+"/x.tar" || subject["dest"] != "home://inbox/y.tar" {
		t.Fatalf("subject %s", paused.Request.Subject)
	}
	if got := getJob(t, x.asExecSrv(), paused.JobID); got.State != wire.JobAuthRequired {
		t.Fatalf("the job is %s, not paused for a human", got.State)
	}
	// approve completes it through the same face.
	_, _, text = callTool(t, cs, mcpface.ToolApprove, map[string]any{"jobId": paused.JobID, "requestId": paused.Request.RequestID, "outcome": map[string]any{"outcome": "selected", "optionId": "allow-once"}})
	if got := waitTerminal(t, x.asExecSrv(), paused.JobID); got.State != wire.JobCompleted {
		t.Fatalf("job ended %s: %s", got.State, text)
	}
	// A malformed fetch is the RPC's invalid_params, as a tool error.
	res, _, text = callTool(t, cs, mcpface.ToolFetch, map[string]any{"target": "target", "url": "ftp://x", "dest": "home://inbox/z.tar", "sha256": digestOfBytes(body)})
	if e := wantToolError(t, res, text); e.Code != wire.CodeInvalidParams || e.Reason != "url" {
		t.Fatalf("malformed: %+v", e)
	}
	// The transfer surface is the face's gate too.
	x = newFetchSrv(t, surfaceResolver{subject: "pair:ed19:aaaa", surfaces: []string{policy.SurfaceExec}}, config.EgressAllow, nil)
	cs = mcpClient(t, x.h)
	res, _, text = callTool(t, cs, mcpface.ToolFetch, map[string]any{"target": "target", "url": srv.URL + "/x.tar", "dest": "home://inbox/w.tar", "sha256": digestOfBytes(body)})
	if e := wantToolError(t, res, text); e.Code != wire.CodePolicyDenied || e.Rule != "surface.transfer" {
		t.Fatalf("exec-only: %+v", e)
	}
	// A daemon without a job store lists the tool but cannot run it.
	x = newFetchSrv(t, surfaceResolver{}, config.EgressAllow, nil)
	x.s.opt.Jobs = nil
	cs = mcpClient(t, x.ctl)
	res, _, text = callTool(t, cs, mcpface.ToolFetch, map[string]any{"target": "target", "url": srv.URL + "/x.tar", "dest": "home://inbox/w.tar", "sha256": digestOfBytes(body)})
	if e := wantToolError(t, res, text); e.Code != wire.CodeMethodNotFound {
		t.Fatalf("no job store: %+v", e)
	}
}
