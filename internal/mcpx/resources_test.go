package mcpx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// The backend is the face's resources half.
func TestBackendImplementsTheResourcesFace(t *testing.T) {
	var _ mcpface.ResourcesBackend = (*Backend)(nil)
}

// startResourcesDaemon is a fake daemon answering the two resources RPCs
// for one job, j-1, which left a text artifact of two pages and a binary
// one of three. pages is what reeve.resources.read answers, by
// "jobId|name|offset", and a test may add to it. The first text page
// names the next page and carries the signed url the proxy must drop.
func startResourcesDaemon(t *testing.T) (*fakeDaemon, map[string]mcpface.ArtifactPage) {
	t.Helper()
	pages := map[string]mcpface.ArtifactPage{
		"j-1|out/a.txt|0":          {Size: 25, Offset: 0, NextOffset: 11, SHA256: "sha256:aa", MIMEType: "text/plain", Text: "hello world", URL: "/v1/transfer/t-1/file?path=out%2Fa.txt&exp=1&sig=ff"},
		"j-1|out/a.txt|11":         {Size: 25, Offset: 11, SHA256: "sha256:aa", MIMEType: "text/plain", Text: "fourteen bytes"},
		"j-1|out/blob.bin|0":       {Size: 3*mcpface.InlineMax + 5, Offset: 0, NextOffset: mcpface.InlineMax, SHA256: "sha256:bb", MIMEType: "application/octet-stream", Blob: []byte{0, 1, 2, 255}},
		"j-1|out/blob.bin|1048576": {Size: 3*mcpface.InlineMax + 5, Offset: mcpface.InlineMax, NextOffset: 2 * mcpface.InlineMax, SHA256: "sha256:bb", Blob: []byte{3, 4}},
	}
	f := startFakeDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.resources.list":
			if jobID, ok := params["jobId"]; ok && jobID != "j-1" {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "jobId %v", jobID)
			}
			return map[string]any{"jobs": []mcpface.JobArtifacts{{JobID: "j-1", State: wire.JobCompleted, Artifacts: []mcpface.Artifact{
				{Name: "out/a.txt", Size: 25, MIMEType: "text/plain"},
				{Name: "out/blob.bin", Size: 3*mcpface.InlineMax + 5, MIMEType: "application/octet-stream"},
			}}}}, nil
		case "reeve.resources.read":
			jobID, _ := params["jobId"].(string)
			name, _ := params["name"].(string)
			offset, _ := params["offset"].(float64)
			page, ok := pages[jobID+"|"+name+"|"+strconv.FormatInt(int64(offset), 10)]
			if !ok {
				return nil, wire.Errf(wire.CodeInvalidParams, "artifact", "no page %v", params)
			}
			return page, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	})
	return f, pages
}

// Through the face, the proxy's backend makes the face register the one
// resource, the artifact template and the two node-scoped file templates,
// and declare the capability; listing asks the daemon nothing.
func TestResourcesAreListedThroughTheProxy(t *testing.T) {
	f, _ := startResourcesDaemon(t)
	ctx := mcpface.WithPrincipal(context.Background(), owner, true)
	cs := connectFace(t, ctx, f.backend(t))
	res, err := cs.ListResources(ctx, &mcp.ListResourcesParams{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Resources) != 1 || res.Resources[0].URI != mcpface.ResourceJobsURI || res.Resources[0].Name != "jobs" || res.Resources[0].MIMEType != "application/json" {
		t.Fatalf("resources %+v", res.Resources)
	}
	tpl, err := cs.ListResourceTemplates(ctx, &mcp.ListResourceTemplatesParams{})
	if err != nil {
		t.Fatal(err)
	}
	if len(tpl.ResourceTemplates) != 3 || tpl.ResourceTemplates[0].URITemplate != mcpface.ResourceArtifactTemplate || tpl.ResourceTemplates[1].URITemplate != mcpface.ResourceNodeFileTemplate || tpl.ResourceTemplates[2].URITemplate != mcpface.ResourceNodeHomeTemplate {
		t.Fatalf("templates %+v", tpl.ResourceTemplates)
	}
	if cs.InitializeResult().Capabilities.Resources == nil {
		t.Fatal("initialize does not declare the resources capability")
	}
	if m := f.methods(); len(m) != 0 {
		t.Fatalf("listing reached the daemon: %v", m)
	}
}

// reeve://jobs asks the local daemon for reeve.resources.list with no
// jobId, and reads as {jobs} in JSON with the uris the face built. A
// named job is asked for with its jobId; no jobs is an empty list.
func TestJobsResourceAsksTheDaemonForTheCallersJobs(t *testing.T) {
	f, _ := startResourcesDaemon(t)
	b := f.backend(t)
	ctx := mcpface.WithPrincipal(context.Background(), owner, true)
	cs := connectFace(t, ctx, b)
	res, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: mcpface.ResourceJobsURI})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Contents) != 1 {
		t.Fatalf("contents %s", short(res.Contents))
	}
	c := res.Contents[0]
	if c.URI != mcpface.ResourceJobsURI || c.MIMEType != "application/json" || c.Blob != nil {
		t.Fatalf("the jobs resource %s", short(c))
	}
	var got struct {
		Jobs []mcpface.JobArtifacts `json:"jobs"`
	}
	if err := json.Unmarshal([]byte(c.Text), &got); err != nil {
		t.Fatalf("%v: %s", err, c.Text)
	}
	if len(got.Jobs) != 1 || got.Jobs[0].JobID != "j-1" || got.Jobs[0].State != wire.JobCompleted || len(got.Jobs[0].Artifacts) != 2 {
		t.Fatalf("jobs %+v", got.Jobs)
	}
	a := got.Jobs[0].Artifacts
	if a[0].URI != "reeve://job/j-1/artifact/out/a.txt" || a[0].Name != "out/a.txt" || a[0].Size != 25 || a[0].MIMEType != "text/plain" ||
		a[1].URI != "reeve://job/j-1/artifact/out/blob.bin" || a[1].Size != 3*mcpface.InlineMax+5 {
		t.Fatalf("artifacts %+v", a)
	}
	if p := f.last("reeve.resources.list").Params; !reflect.DeepEqual(p, map[string]any{}) {
		t.Fatalf("the list params %v, want none", p)
	}
	if !slices.Equal(f.methods(), []string{"reeve.resources.list"}) {
		t.Fatalf("calls %v", f.methods())
	}
	// A named job is asked for with its jobId.
	jobs, err := b.Artifacts(ctx, owner, "j-1")
	if err != nil || len(jobs) != 1 || jobs[0].JobID != "j-1" || jobs[0].Artifacts[1].URI != "" {
		t.Fatalf("the artifacts of j-1: %+v %v", jobs, err)
	}
	if p := f.last("reeve.resources.list").Params; !reflect.DeepEqual(p, map[string]any{"jobId": "j-1"}) {
		t.Fatalf("the named list params %v", p)
	}
	// A job without artifacts is listed with none, and no jobs at all is
	// an empty list, not nil.
	list := f.handle
	f.handle = func(method string, params map[string]any) (any, *wire.Error) {
		if method != "reeve.resources.list" {
			return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
		}
		return map[string]any{"jobs": []mcpface.JobArtifacts{{JobID: "j-2", State: wire.JobFailed}}}, nil
	}
	if res, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: mcpface.ResourceJobsURI}); err != nil || !strings.Contains(res.Contents[0].Text, `"artifacts": []`) {
		t.Fatalf("a job without artifacts: %v %+v", err, res)
	}
	f.handle = func(string, map[string]any) (any, *wire.Error) { return map[string]any{}, nil }
	if jobs, err = b.Artifacts(ctx, owner, ""); err != nil || jobs == nil || len(jobs) != 0 {
		t.Fatalf("no jobs: %#v %v", jobs, err)
	}
	f.handle = list
}

// A template read asks the daemon for reeve.resources.read with the jobId,
// the name and the offset, and answers the page: text as text, with the
// paging facts in _meta.reeve and no url; a blob, base64 from the daemon,
// as bytes; the offset the client pages with reaches the daemon as it was.
func TestArtifactPagesThroughTheProxy(t *testing.T) {
	f, _ := startResourcesDaemon(t)
	ctx := mcpface.WithPrincipal(context.Background(), owner, true)
	cs := connectFace(t, ctx, f.backend(t))
	const uri = "reeve://job/j-1/artifact/out/a.txt"

	res, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri})
	if err != nil {
		t.Fatal(err)
	}
	c := res.Contents[0]
	if c.Text != "hello world" || c.Blob != nil || c.MIMEType != "text/plain" || c.URI != uri {
		t.Fatalf("a text page %s", short(c))
	}
	if meta := pageMeta(t, res); !reflect.DeepEqual(meta, map[string]any{"size": 25.0, "offset": 0.0, "sha256": "sha256:aa", "nextOffset": 11.0}) {
		t.Fatalf("_meta.reeve %v", meta)
	}
	// The proxy asks for no URL (it would only drop it), so the node
	// copies nothing for a running job's large artifact.
	if p := f.last("reeve.resources.read").Params; !reflect.DeepEqual(p, map[string]any{"jobId": "j-1", "name": "out/a.txt", "offset": float64(0), "url": false}) {
		t.Fatalf("the read params %v", p)
	}
	// The last page names none.
	res, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri, Meta: mcp.Meta{"reeve": map[string]any{"offset": 11}}})
	if err != nil {
		t.Fatal(err)
	}
	if c = res.Contents[0]; c.Text != "fourteen bytes" || c.URI != uri {
		t.Fatalf("the last page %s", short(c))
	}
	if meta := pageMeta(t, res); !reflect.DeepEqual(meta, map[string]any{"size": 25.0, "offset": 11.0, "sha256": "sha256:aa"}) {
		t.Fatalf("the last page's _meta.reeve %v", meta)
	}
	if p := f.last("reeve.resources.read").Params; !reflect.DeepEqual(p, map[string]any{"jobId": "j-1", "name": "out/a.txt", "offset": float64(11), "url": false}) {
		t.Fatalf("the paged read params %v", p)
	}
	// A blob page.
	const bin = "reeve://job/j-1/artifact/out/blob.bin"
	res, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: bin})
	if err != nil {
		t.Fatal(err)
	}
	if c = res.Contents[0]; c.Text != "" || !bytes.Equal(c.Blob, []byte{0, 1, 2, 255}) || c.MIMEType != "application/octet-stream" || c.URI != bin {
		t.Fatalf("a blob page %s", short(c))
	}
	if meta := pageMeta(t, res); meta["size"] != float64(3*mcpface.InlineMax+5) || meta["nextOffset"] != float64(mcpface.InlineMax) || meta["sha256"] != "sha256:bb" {
		t.Fatalf("the blob page's _meta.reeve %v", meta)
	}
	// A MiB in reaches the daemon as 1048576.
	res, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: bin, Meta: mcp.Meta{"reeve": map[string]any{"offset": 1048576}}})
	if err != nil {
		t.Fatal(err)
	}
	if c = res.Contents[0]; !bytes.Equal(c.Blob, []byte{3, 4}) {
		t.Fatalf("the second blob page %s", short(c))
	}
	if meta := pageMeta(t, res); meta["offset"] != float64(1048576) || meta["nextOffset"] != float64(2097152) {
		t.Fatalf("the second blob page's _meta.reeve %v", meta)
	}
	if p := f.last("reeve.resources.read").Params; !reflect.DeepEqual(p, map[string]any{"jobId": "j-1", "name": "out/blob.bin", "offset": float64(1048576), "url": false}) {
		t.Fatalf("the MiB read params %v", p)
	}
	// The job is looked up where it runs once before the first page (the
	// fake has no reeve.jobs.where, as an old daemon: the job stays the
	// local daemon's), then paged four times without being asked again.
	if want := []string{"reeve.jobs.where", "reeve.resources.read", "reeve.resources.read", "reeve.resources.read", "reeve.resources.read"}; !slices.Equal(f.methods(), want) {
		t.Fatalf("calls %v, want %v", f.methods(), want)
	}
}

// The daemon's refusal comes back with its code and reason: from the
// backend as the same *wire.Error, through the face as a JSON-RPC error
// carrying the data (target_unavailable excepted: the Go SDK's client
// claims its code for itself). A page off the contract is an
// internal_error.
func TestResourceRefusalsAndOffContractPages(t *testing.T) {
	f, pages := startResourcesDaemon(t)
	b := f.backend(t)
	ctx := mcpface.WithPrincipal(context.Background(), owner, true)
	cs := connectFace(t, ctx, b)

	denied := wire.NewError(wire.CodePolicyDenied, "policy_denied", "policy denied: artifacts.sensitive")
	list := f.handle
	f.handle = func(string, map[string]any) (any, *wire.Error) { return nil, denied }
	_, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: mcpface.ResourceJobsURI})
	assertFaceError(t, err, wire.CodePolicyDenied, "policy_denied")
	_, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://job/j-1/artifact/out/a.txt"})
	assertFaceError(t, err, wire.CodePolicyDenied, "policy_denied")
	var rpcErr *jsonrpc.Error
	if !errors.As(err, &rpcErr) || rpcErr.Message != denied.Message {
		t.Fatalf("the refusal's message: %v", err)
	}
	if _, err = b.Artifacts(ctx, owner, ""); !sameError(err, denied) {
		t.Fatalf("the daemon's error did not come back unchanged: %v", err)
	}
	if _, err = b.ArtifactPage(ctx, owner, "j-1", "out/a.txt", 0); !sameError(err, denied) {
		t.Fatalf("the daemon's error did not come back unchanged: %v", err)
	}
	// A target_unavailable is the daemon's answer unchanged too. Through
	// the face the Go SDK's client takes a JSON-RPC error of -32003 for
	// its own "client is closing" sentinel and reports the read as a
	// closed connection, with the daemon's words in the text: the code is
	// the backend's to answer, as above.
	gone := wire.NewError(wire.CodeTargetUnavailable, "target_unavailable", `the node of job "j-9" is not in the fleet`)
	f.handle = func(string, map[string]any) (any, *wire.Error) { return nil, gone }
	_, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://job/j-9/artifact/out/a.txt"})
	if err == nil || !errors.Is(err, mcp.ErrConnectionClosed) || !strings.Contains(err.Error(), gone.Message) {
		t.Fatalf("a target_unavailable through the face: %v", err)
	}
	if _, err = b.ArtifactPage(ctx, owner, "j-9", "out/a.txt", 0); !sameError(err, gone) {
		t.Fatalf("the daemon's error did not come back unchanged: %v", err)
	}
	f.handle = list

	// Pages off the contract: both text and blob, neither, not the page
	// asked for, a next page at or before this one.
	pages["j-1|out/both.bin|0"] = mcpface.ArtifactPage{Size: 2, Offset: 0, SHA256: "sha256:ee", MIMEType: "text/plain", Text: "x", Blob: []byte{1}}
	pages["j-1|out/neither.txt|0"] = mcpface.ArtifactPage{Size: 10, Offset: 0, SHA256: "sha256:ee", MIMEType: "text/plain"}
	// An empty artifact's page carries neither, and is the page.
	pages["j-1|out/empty.txt|0"] = mcpface.ArtifactPage{Size: 0, Offset: 0, SHA256: "sha256:00", MIMEType: "text/plain"}
	pages["j-1|out/elsewhere.txt|0"] = mcpface.ArtifactPage{Size: 5, Offset: 3, SHA256: "sha256:ee", Text: "lo"}
	pages["j-1|out/back.txt|4"] = mcpface.ArtifactPage{Size: 9, Offset: 4, NextOffset: 4, SHA256: "sha256:ee", Text: "xy"}
	for _, bad := range []struct {
		uri    string
		offset int
	}{
		{"reeve://job/j-1/artifact/out/both.bin", 0},
		{"reeve://job/j-1/artifact/out/neither.txt", 0},
		{"reeve://job/j-1/artifact/out/elsewhere.txt", 0},
		{"reeve://job/j-1/artifact/out/back.txt", 4},
	} {
		_, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: bad.uri, Meta: mcp.Meta{"reeve": map[string]any{"offset": bad.offset}}})
		assertFaceError(t, err, wire.CodeInternalError, "internal_error")
		var we *wire.Error
		if _, err = b.ArtifactPage(ctx, owner, "j-1", strings.TrimPrefix(bad.uri, "reeve://job/j-1/artifact/"), int64(bad.offset)); !errors.As(err, &we) || we.Code != wire.CodeInternalError || we.Data.Reason != "internal_error" {
			t.Fatalf("%s: %v", bad.uri, err)
		}
	}
	// An empty artifact is read as the empty page: neither text nor
	// blob, no next page, the size 0.
	res, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://job/j-1/artifact/out/empty.txt"})
	if err != nil {
		t.Fatalf("an empty artifact: %v", err)
	}
	if c := res.Contents[0]; c.Text != "" || c.Blob != nil {
		t.Fatalf("an empty artifact's page %s", short(c))
	}
	if m := pageMeta(t, res); m["size"] != 0.0 {
		t.Fatalf("_meta.reeve %v", m)
	}
	if _, has := pageMeta(t, res)["nextOffset"]; has {
		t.Fatalf("an empty artifact names a next page: %v", res.Meta)
	}
	// A page of more than InlineMax bytes is refused the same way; a daemon
	// never answers one, so the check is asked directly.
	big := mcpface.ArtifactPage{Size: mcpface.InlineMax + 1, Offset: 0, SHA256: "sha256:ff", Blob: make([]byte, mcpface.InlineMax+1)}
	var we *wire.Error
	if err = checkPage("j-1", "out/big.bin", 0, &big); !errors.As(err, &we) || we.Code != wire.CodeInternalError {
		t.Fatalf("a page over InlineMax: %v", err)
	}
	big.Blob = big.Blob[:mcpface.InlineMax]
	if err = checkPage("j-1", "out/big.bin", 0, &big); err != nil {
		t.Fatalf("a page of exactly InlineMax: %v", err)
	}
}

// A job on another node is read there: the artifact of j-b, which Exec
// ran on mac-studio, and j-b's list are asked of that node's daemon, and
// the caller's jobs stay the local daemon's. A node nothing serves is
// named by its target, with the code and reason Exec gives.
func TestArtifactsOfAJobOnAnotherNodeAreAskedThere(t *testing.T) {
	f := startFakeDaemon(t, fleetHandler)
	b := f.backend(t)
	remote := startRemoteDaemon(t, false)
	base := remote.handle
	remote.handle = func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.resources.list":
			if !reflect.DeepEqual(params, map[string]any{"jobId": "j-b"}) {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "%s %v", method, params)
			}
			return map[string]any{"jobs": []mcpface.JobArtifacts{{JobID: "j-b", State: wire.JobCompleted, Artifacts: []mcpface.Artifact{{Name: "out/a.txt", Size: 11, MIMEType: "text/plain"}}}}}, nil
		case "reeve.resources.read":
			if !reflect.DeepEqual(params, map[string]any{"jobId": "j-b", "name": "out/a.txt", "offset": float64(0), "url": false}) {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "%s %v", method, params)
			}
			return mcpface.ArtifactPage{Size: 11, Offset: 0, SHA256: "sha256:dd", MIMEType: "text/plain", Text: "hello node"}, nil
		}
		return base(method, params)
	}
	storeCredential(t, f.home, remote)
	ctx := mcpface.WithPrincipal(context.Background(), owner, true)
	if _, err := b.Exec(ctx, owner, mcpface.ExecRequest{Target: "mac-studio", Cmd: "go version"}); err != nil {
		t.Fatal(err)
	}
	cs := connectFace(t, ctx, b)
	res, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://job/j-b/artifact/out/a.txt"})
	if err != nil || res.Contents[0].Text != "hello node" {
		t.Fatalf("the remote artifact: %v %+v", err, res)
	}
	jobs, err := b.Artifacts(ctx, owner, "j-b")
	if err != nil || len(jobs) != 1 || jobs[0].JobID != "j-b" || len(jobs[0].Artifacts) != 1 {
		t.Fatalf("the remote job's artifacts: %+v %v", jobs, err)
	}
	if want := []string{"reeve.exec.prepare", "reeve.exec.run", "reeve.resources.read", "reeve.resources.list"}; !slices.Equal(remote.methods(), want) {
		t.Fatalf("the remote node was asked %v, want %v", remote.methods(), want)
	}
	// The caller's jobs are the local daemon's, asked without a jobId;
	// the local daemon saw the lookup, the track of j-b and that.
	f.handle = func(method string, params map[string]any) (any, *wire.Error) {
		if method == "reeve.resources.list" {
			if len(params) != 0 {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "the caller's jobs %v", params)
			}
			return map[string]any{"jobs": []mcpface.JobArtifacts{}}, nil
		}
		return fleetHandler(method, params)
	}
	if res, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: mcpface.ResourceJobsURI}); err != nil || !strings.Contains(res.Contents[0].Text, `"jobs": []`) {
		t.Fatalf("reeve://jobs: %v %+v", err, res)
	}
	if want := "reeve.describe,reeve.fleet,reeve.jobs.track,reeve.resources.list"; strings.Join(f.methods(), ",") != want {
		t.Fatalf("the local daemon was asked %v, want %s", f.methods(), want)
	}
	// A node nothing serves: the job is remembered with the client of
	// the target, as Exec remembers it, and the read names the target.
	unreachable, needle := unreachableTarget(t)
	pairings, err := identity.ReadPairings(f.home)
	if err != nil {
		t.Fatal(err)
	}
	pairings[peer.NodeID] = identity.Pairing{URL: unreachable, Token: "t", Name: peer.Name, PairedAt: time.Now().UTC()}
	if err := identity.WritePairings(f.home, pairings); err != nil {
		t.Fatal(err)
	}
	c, _, err := b.remote.Client(ctx, "mac-studio")
	if err != nil {
		t.Fatal(err)
	}
	b.remember(ctx, "j-b", c, peer.NodeID)
	var we *wire.Error
	_, err = b.ArtifactPage(ctx, owner, "j-b", "out/a.txt", 0)
	if !errors.As(err, &we) || we.Code != wire.CodeTargetUnavailable || we.Data.Reason != "daemon_unreachable" || !strings.Contains(err.Error(), needle) || !strings.Contains(err.Error(), "reeve serve") {
		t.Fatalf("an unreachable node's artifact: %v", err)
	}
	_, err = b.Artifacts(ctx, owner, "j-b")
	if !errors.As(err, &we) || we.Data.Reason != "daemon_unreachable" || !strings.Contains(err.Error(), needle) {
		t.Fatalf("an unreachable node's list: %v", err)
	}
	// Through the face the read fails with the same words (the code is
	// the SDK's to mangle, see TestResourceRefusalsAndOffContractPages).
	_, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://job/j-b/artifact/out/a.txt"})
	if err == nil || !strings.Contains(err.Error(), needle) || !strings.Contains(err.Error(), "reeve serve") {
		t.Fatalf("an unreachable node through the face: %v", err)
	}
}

// With no daemon on the control endpoint, the resources answer as every
// other method does: daemon_unreachable naming the endpoint and the way
// out, and the same words reach a client reading through the face.
func TestResourcesWithoutADaemonAreNamed(t *testing.T) {
	home := shortHome(t)
	c, err := rpcclient.Control(home)
	if err != nil {
		t.Fatal(err)
	}
	b := New(c, home, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx := mcpface.WithPrincipal(context.Background(), owner, true)
	// The endpoint is named by its path: run/ under the root on unix,
	// the pipe on Windows.
	endpoint := filepath.Join(home, "run")
	if runtime.GOOS == "windows" {
		endpoint = control.PipePrefix
	}
	var we *wire.Error
	for _, err := range []error{
		func() error { _, err := b.Artifacts(ctx, owner, ""); return err }(),
		func() error { _, err := b.ArtifactPage(ctx, owner, "j-1", "out/a.txt", 0); return err }(),
	} {
		if !errors.As(err, &we) || we.Code != wire.CodeTargetUnavailable || we.Data.Reason != "daemon_unreachable" || !strings.Contains(err.Error(), endpoint) || !strings.Contains(err.Error(), "reeve serve") {
			t.Fatalf("no daemon: %v", err)
		}
	}
	// Through the face the reads fail with the same words; the -32003 of
	// target_unavailable is not readable as a code on this side (see
	// TestResourceRefusalsAndOffContractPages).
	cs := connectFace(t, ctx, b)
	for _, uri := range []string{mcpface.ResourceJobsURI, "reeve://job/j-1/artifact/out/a.txt"} {
		_, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri})
		if err == nil || !strings.Contains(err.Error(), endpoint) || !strings.Contains(err.Error(), "reeve serve") {
			t.Fatalf("%s with no daemon: %v", uri, err)
		}
	}
}

// The backend is the face's files half.
func TestBackendImplementsTheFilesFace(t *testing.T) {
	var _ mcpface.FilesBackend = (*Backend)(nil)
}

// startFileDaemon is a fake daemon answering reeve.resources.file for a
// text file under the home of two pages and a binary one by its absolute
// path, by "path|offset"; a test may add to the pages. The first pages
// carry the signed url the proxy must drop. It is testbox, so a node
// target naming this node resolves to it.
func startFileDaemon(t *testing.T) (*fakeDaemon, map[string]mcpface.FilePage) {
	t.Helper()
	pages := map[string]mcpface.FilePage{
		"home://logs/a.log|0":  {Size: 25, Offset: 0, NextOffset: 11, PageSHA256: "sha256:aa", MIMEType: "text/plain", Text: "hello world", URL: "/v1/transfer/t-1/file?path=logs%2Fa.log&exp=1&sig=ff"},
		"home://logs/a.log|11": {Size: 25, Offset: 11, PageSHA256: "sha256:bb", MIMEType: "text/plain", Text: "fourteen bytes"},
		"/var/log/a.bin|0":     {Size: 3*mcpface.InlineMax + 5, Offset: 0, NextOffset: mcpface.InlineMax, PageSHA256: "sha256:cc", MIMEType: "application/octet-stream", Blob: []byte{0, 1, 2, 255}, URL: "/v1/transfer/t-2/file?path=a.bin&exp=1&sig=ee"},
	}
	f := startFakeDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.describe":
			return thisNode, nil
		case "reeve.resources.file":
			path, _ := params["path"].(string)
			offset, _ := params["offset"].(float64)
			page, ok := pages[path+"|"+strconv.FormatInt(int64(offset), 10)]
			if !ok {
				return nil, wire.Errf(wire.CodeInvalidParams, "path", "no page of %s at %v", path, offset)
			}
			return page, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	})
	return f, pages
}

// A file on a node is asked of that node: reeve://node/TESTBOX/home/...
// resolves the target to this node and asks its daemon for
// reeve.resources.file with the path spelled as a pull's entry and the
// offset, and the page comes back inline with its facts in _meta.reeve
// and no url, since the proxy's client cannot fetch the daemon's; a page
// at an offset and a blob page cross the same way; the daemon's refusal
// comes back with its code and reason.
func TestProxyFilePageComesFromTheNode(t *testing.T) {
	f, _ := startFileDaemon(t)
	b := f.backend(t)
	ctx := mcpface.WithPrincipal(context.Background(), owner, true)
	cs := connectFace(t, ctx, b)

	res, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://node/testbox/home/logs/a.log"})
	if err != nil {
		t.Fatal(err)
	}
	c := res.Contents[0]
	if c.Text != "hello world" || c.Blob != nil || c.MIMEType != "text/plain" || c.URI != "reeve://node/testbox/home/logs/a.log" {
		t.Fatalf("a text page %s", short(c))
	}
	if meta := pageMeta(t, res); !reflect.DeepEqual(meta, map[string]any{"size": 25.0, "offset": 0.0, "nextOffset": 11.0, "pageSha256": "sha256:aa"}) {
		t.Fatalf("_meta.reeve %v", meta)
	}
	// The proxy asks for no signed download: it could only drop it, and
	// the node would copy the file for it.
	if p := f.last("reeve.resources.file").Params; !reflect.DeepEqual(p, map[string]any{"path": "home://logs/a.log", "offset": float64(0), "url": false}) {
		t.Fatalf("the file params %v", p)
	}
	// The page a client pages with reaches the daemon as it was; the last
	// page names none.
	res, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://node/testbox/home/logs/a.log", Meta: mcp.Meta{"reeve": map[string]any{"offset": 11}}})
	if err != nil {
		t.Fatal(err)
	}
	if c = res.Contents[0]; c.Text != "fourteen bytes" {
		t.Fatalf("the last page %s", short(c))
	}
	if meta := pageMeta(t, res); !reflect.DeepEqual(meta, map[string]any{"size": 25.0, "offset": 11.0, "pageSha256": "sha256:bb"}) {
		t.Fatalf("the last page's _meta.reeve %v", meta)
	}
	if p := f.last("reeve.resources.file").Params; !reflect.DeepEqual(p, map[string]any{"path": "home://logs/a.log", "offset": float64(11), "url": false}) {
		t.Fatalf("the paged file params %v", p)
	}
	// A blob page by absolute path.
	res, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://node/testbox/file/var/log/a.bin"})
	if err != nil {
		t.Fatal(err)
	}
	if c = res.Contents[0]; c.Text != "" || !bytes.Equal(c.Blob, []byte{0, 1, 2, 255}) || c.MIMEType != "application/octet-stream" {
		t.Fatalf("a blob page %s", short(c))
	}
	if meta := pageMeta(t, res); meta["nextOffset"] != float64(mcpface.InlineMax) || meta["pageSha256"] != "sha256:cc" {
		t.Fatalf("the blob page's _meta.reeve %v", meta)
	}
	if _, has := pageMeta(t, res)["url"]; has {
		t.Fatalf("the proxy passed the daemon's url on: %v", res.Meta)
	}
	if p := f.last("reeve.resources.file").Params; !reflect.DeepEqual(p, map[string]any{"path": "/var/log/a.bin", "offset": float64(0), "url": false}) {
		t.Fatalf("the blob page's params %v", p)
	}
	// The target was resolved once, by describe; then the node was asked.
	if want := "reeve.describe,reeve.resources.file,reeve.resources.file,reeve.resources.file"; strings.Join(f.methods(), ",") != want {
		t.Fatalf("calls %v, want %s", f.methods(), want)
	}

	// From the backend itself: an empty target is this node's daemon, and
	// the url is dropped before the page leaves the proxy.
	page, err := b.FilePage(ctx, owner, "", "home://logs/a.log", 0)
	if err != nil || page.Text != "hello world" || page.URL != "" || page.PageSHA256 != "sha256:aa" || page.NextOffset != 11 {
		t.Fatalf("an empty target: %+v %v", page, err)
	}
	if p := f.last("reeve.resources.file").Params; !reflect.DeepEqual(p, map[string]any{"path": "home://logs/a.log", "offset": float64(0), "url": false}) {
		t.Fatalf("the empty target's params %v", p)
	}
	// The daemon's refusal is its own, through the backend and the face.
	denied := wire.NewError(wire.CodePolicyDenied, "policy_denied", "home://secrets/.env matches the sensitive deny list (.env)")
	list := f.handle
	f.handle = func(string, map[string]any) (any, *wire.Error) { return nil, denied }
	if _, err = b.FilePage(ctx, owner, "", "home://secrets/.env", 0); !sameError(err, denied) {
		t.Fatalf("the daemon's error did not come back unchanged: %v", err)
	}
	_, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://node/testbox/home/secrets/.env"})
	assertFaceError(t, err, wire.CodePolicyDenied, "policy_denied")
	f.handle = list
}

// The proxy serves the two node-scoped templates, and through the face
// they are listed next to the artifact template; listing asks the daemon
// nothing.
func TestProxyFileTemplatesAreTheNodes(t *testing.T) {
	f, _ := startFileDaemon(t)
	b := f.backend(t)
	if want := []string{mcpface.ResourceNodeHomeTemplate, mcpface.ResourceNodeFileTemplate}; !slices.Equal(b.FileTemplates(), want) {
		t.Fatalf("FileTemplates %v, want %v", b.FileTemplates(), want)
	}
	ctx := mcpface.WithPrincipal(context.Background(), owner, true)
	cs := connectFace(t, ctx, b)
	tpl, err := cs.ListResourceTemplates(ctx, &mcp.ListResourceTemplatesParams{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, tt := range tpl.ResourceTemplates {
		got = append(got, tt.URITemplate)
	}
	if want := []string{mcpface.ResourceArtifactTemplate, mcpface.ResourceNodeFileTemplate, mcpface.ResourceNodeHomeTemplate}; !slices.Equal(got, want) {
		t.Fatalf("templates %v, want %v", got, want)
	}
	for _, tt := range tpl.ResourceTemplates {
		if strings.HasPrefix(tt.URITemplate, "reeve://node/") && !strings.Contains(tt.Description, "One file on the node by its path") {
			t.Fatalf("a file template's description %q", tt.Description)
		}
	}
	if m := f.methods(); len(m) != 0 {
		t.Fatalf("listing reached the daemon: %v", m)
	}
}

// A daemon page off the contract is an internal_error, never a half
// answer: both text and blob; the same for neither on a non-empty file,
// a page that ends past the file, one over InlineMax, one at another
// offset than asked, and a next page at or before this one.
func TestProxyFilePageRefusesADaemonPageOffContract(t *testing.T) {
	f, pages := startFileDaemon(t)
	b := f.backend(t)
	ctx := mcpface.WithPrincipal(context.Background(), owner, true)
	cs := connectFace(t, ctx, b)
	pages["home://both.bin|0"] = mcpface.FilePage{Size: 2, Offset: 0, PageSHA256: "sha256:ee", MIMEType: "text/plain", Text: "x", Blob: []byte{1}}
	pages["home://neither.txt|0"] = mcpface.FilePage{Size: 10, Offset: 0, PageSHA256: "sha256:ee", MIMEType: "text/plain"}
	pages["home://empty.txt|0"] = mcpface.FilePage{Size: 0, Offset: 0, MIMEType: "text/plain"}
	pages["home://elsewhere.txt|0"] = mcpface.FilePage{Size: 5, Offset: 3, PageSHA256: "sha256:ee", Text: "lo"}
	pages["home://back.txt|4"] = mcpface.FilePage{Size: 9, Offset: 4, NextOffset: 4, PageSHA256: "sha256:ee", Text: "xy"}
	for _, bad := range []struct {
		path   string
		offset int64
	}{
		{"home://both.bin", 0}, {"home://neither.txt", 0}, {"home://elsewhere.txt", 0}, {"home://back.txt", 4},
	} {
		var we *wire.Error
		if _, err := b.FilePage(ctx, owner, "", bad.path, bad.offset); !errors.As(err, &we) || we.Code != wire.CodeInternalError || we.Data.Reason != "internal_error" {
			t.Fatalf("%s: %v", bad.path, err)
		}
		_, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://node/testbox/home/" + strings.TrimPrefix(bad.path, "home://"), Meta: mcp.Meta{"reeve": map[string]any{"offset": bad.offset}}})
		assertFaceError(t, err, wire.CodeInternalError, "internal_error")
	}
	// An empty file is the empty page: neither text nor blob, the page.
	res, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://node/testbox/home/empty.txt"})
	if err != nil {
		t.Fatalf("an empty file: %v", err)
	}
	if c := res.Contents[0]; c.Text != "" || c.Blob != nil {
		t.Fatalf("an empty file's page %s", short(c))
	}
	if m := pageMeta(t, res); m["size"] != 0.0 {
		t.Fatalf("_meta.reeve %v", m)
	}
	// A page over InlineMax is refused the same way; a daemon never
	// answers one, so the check is asked directly.
	big := mcpface.FilePage{Size: mcpface.InlineMax + 1, Offset: 0, PageSHA256: "sha256:ff", Blob: make([]byte, mcpface.InlineMax+1)}
	var we *wire.Error
	if err = checkFilePage("home://big.bin", 0, &big); !errors.As(err, &we) || we.Code != wire.CodeInternalError {
		t.Fatalf("a page over InlineMax: %v", err)
	}
	big.Blob = big.Blob[:mcpface.InlineMax]
	if err = checkFilePage("home://big.bin", 0, &big); err != nil {
		t.Fatalf("a page of exactly InlineMax: %v", err)
	}
}

// short is a value for a failure message: its JSON, cut at 2 KiB, since a
// page can be a megabyte and a log line that size stalls the runner.
func short(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%+v", v)
	}
	if len(b) <= 2048 {
		return string(b)
	}
	return string(b[:2048]) + fmt.Sprintf("... (%d bytes)", len(b))
}

// pageMeta is _meta.reeve of a page read through the face.
func pageMeta(t *testing.T, res *mcp.ReadResourceResult) map[string]any {
	t.Helper()
	if len(res.Contents) != 1 {
		t.Fatalf("contents %s", short(res.Contents))
	}
	reeve, ok := res.Meta["reeve"].(map[string]any)
	if !ok {
		t.Fatalf("_meta %v", res.Meta)
	}
	return reeve
}

// assertFaceError is that a read through the face failed as a JSON-RPC
// error with reeve's code, and the reason in its data.
func assertFaceError(t *testing.T, err error, code int, reason string) {
	t.Helper()
	if err == nil {
		t.Fatalf("no error, wanted %d %s", code, reason)
	}
	var rpcErr *jsonrpc.Error
	if !errors.As(err, &rpcErr) || rpcErr.Code != int64(code) {
		t.Fatalf("error %T %v, wanted code %d", err, err, code)
	}
	var data wire.ErrorData
	if err := json.Unmarshal(rpcErr.Data, &data); err != nil || data.Reason != reason {
		t.Fatalf("data %s, wanted reason %s: %v", rpcErr.Data, reason, err)
	}
}

// unreachableTarget is a target nothing serves: a socket that is not
// there on unix, a pipe that is not there on Windows; needle is what
// names it in an error.
func unreachableTarget(t *testing.T) (target, needle string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return "pipe:" + control.PipePrefix + "none-" + strconv.FormatInt(time.Now().UnixNano(), 10), "none-"
	}
	return "unix://" + filepath.Join(t.TempDir(), "none.sock"), "none.sock"
}

// A full page crosses the proxy whole: 1 MiB of blob is about 1.4 MiB of
// base64 on the wire, past wire.MaxBody, the bound on what a caller may
// send the daemon. What a client reads is bounded by
// rpcclient.MaxAnswer, which a page never reaches.
func TestAFullPageCrossesTheProxyWhole(t *testing.T) {
	f, pages := startResourcesDaemon(t)
	full := bytes.Repeat([]byte{0xff}, mcpface.InlineMax)
	pages["j-1|out/full.bin|0"] = mcpface.ArtifactPage{Size: mcpface.InlineMax + 1, Offset: 0, NextOffset: mcpface.InlineMax, SHA256: "sha256:cc", MIMEType: "application/octet-stream", Blob: full}
	ctx := mcpface.WithPrincipal(context.Background(), owner, true)
	cs := connectFace(t, ctx, f.backend(t))
	res, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://job/j-1/artifact/out/full.bin"})
	if err != nil {
		t.Fatalf("a full page: %v", err)
	}
	if c := res.Contents[0]; c.Text != "" || !bytes.Equal(c.Blob, full) {
		t.Fatalf("the page came back as %d bytes of blob, %d of text", len(c.Blob), len(c.Text))
	}
	if meta := pageMeta(t, res); meta["nextOffset"] != float64(mcpface.InlineMax) {
		t.Fatalf("_meta.reeve %v", meta)
	}
}
