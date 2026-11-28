package mcpface

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// fakeResources is a Backend with the resources half over memory: two jobs,
// the first with a text artifact, a binary one of three pages and a secret
// the policy refuses; the second with nothing.
type fakeResources struct {
	fakeBackend
	jobs    []JobArtifacts
	pages   map[string]ArtifactPage
	refused map[string]error
	asked   []string // "jobID|name|offset" per page asked
}

func newFakeResources() *fakeResources {
	return &fakeResources{
		jobs: []JobArtifacts{
			{JobID: "j-1", State: wire.JobCompleted, Artifacts: []Artifact{
				{Name: "stdout.txt", Size: 11, MIMEType: "text/plain"},
				{Name: "out/report final.html", Size: 4096, MIMEType: "text/html"},
				{Name: "out/blob.bin", Size: 3*InlineMax + 5, MIMEType: "application/octet-stream"},
				{Name: "out/id_rsa", Size: 1704, MIMEType: "application/octet-stream"},
			}},
			{JobID: "j-2", State: wire.JobFailed},
		},
		pages: map[string]ArtifactPage{
			"j-1|stdout.txt|0":            {Size: 11, Offset: 0, SHA256: "sha256:aa", MIMEType: "text/plain", Text: "hello world"},
			"j-1|out/report final.html|0": {Size: 4096, Offset: 0, SHA256: "sha256:bb", MIMEType: "text/html", Text: "<html>", URL: "/v1/transfer/t-1/file?path=out%2Freport+final.html&exp=1&sig=ff"},
			"j-1|out/blob.bin|0":          {Size: 3*InlineMax + 5, Offset: 0, NextOffset: InlineMax, SHA256: "sha256:cc", MIMEType: "application/octet-stream", Blob: []byte{0, 1, 2}},
			"j-1|out/blob.bin|1048576":    {Size: 3*InlineMax + 5, Offset: InlineMax, NextOffset: 2 * InlineMax, SHA256: "sha256:cc", Blob: []byte{3, 4}},
			"j-1|out/blob.bin|2097152":    {Size: 3*InlineMax + 5, Offset: 2 * InlineMax, SHA256: "sha256:cc", Blob: []byte{9}},
		},
		refused: map[string]error{
			"j-1|out/id_rsa": wire.Errf(wire.CodePolicyDenied, "policy_denied", "policy denied: repos.allow"),
		},
	}
}

func (f *fakeResources) Artifacts(_ context.Context, p wire.Principal, jobID string) ([]JobArtifacts, error) {
	f.seen(p)
	var out []JobArtifacts
	for _, j := range f.jobs {
		if jobID == "" || j.JobID == jobID {
			out = append(out, j)
		}
	}
	return out, nil
}

func (f *fakeResources) ArtifactPage(_ context.Context, p wire.Principal, jobID, name string, offset int64) (ArtifactPage, error) {
	f.seen(p)
	f.asked = append(f.asked, jobID+"|"+name+"|"+itoa(offset))
	if err, ok := f.refused[jobID+"|"+name]; ok {
		return ArtifactPage{}, err
	}
	page, ok := f.pages[jobID+"|"+name+"|"+itoa(offset)]
	if !ok {
		return ArtifactPage{}, wire.Errf(wire.CodeInvalidParams, "artifact", "%s has no artifact %s", jobID, name)
	}
	return page, nil
}

func itoa(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// The face lists one resource and one template, and nothing else changes:
// the tools are the same eight.
func TestResourcesAreListed(t *testing.T) {
	ctx := WithPrincipal(context.Background(), owner, true)
	cs := connect(t, ctx, newFakeResources())
	res, err := cs.ListResources(ctx, &mcp.ListResourcesParams{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Resources) != 1 || res.Resources[0].URI != ResourceJobsURI {
		t.Fatalf("resources %+v", res.Resources)
	}
	if res.Resources[0].MIMEType != "application/json" || res.Resources[0].Name != "jobs" {
		t.Fatalf("the jobs resource %+v", res.Resources[0])
	}
	tpl, err := cs.ListResourceTemplates(ctx, &mcp.ListResourceTemplatesParams{})
	if err != nil {
		t.Fatal(err)
	}
	if len(tpl.ResourceTemplates) != 1 || tpl.ResourceTemplates[0].URITemplate != ResourceArtifactTemplate {
		t.Fatalf("templates %+v", tpl.ResourceTemplates)
	}
	if cs.InitializeResult().Capabilities.Resources == nil {
		t.Fatal("initialize does not declare the resources capability")
	}
	tools, err := cs.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil {
		t.Fatal(err)
	}
	if len(tools.Tools) != len(ToolNames) {
		t.Fatalf("the tools are now %d", len(tools.Tools))
	}
}

// reeve://jobs reads as the caller's jobs with artifacts, each artifact
// with the uri it is read by; a job with none is listed as having none.
func TestJobsResourceListsArtifactsWithTheirURIs(t *testing.T) {
	f := newFakeResources()
	ctx := WithPrincipal(context.Background(), owner, true)
	cs := connect(t, ctx, f)
	res, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: ResourceJobsURI})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Contents) != 1 {
		t.Fatalf("contents %+v", res.Contents)
	}
	c := res.Contents[0]
	if c.URI != ResourceJobsURI || c.MIMEType != "application/json" || c.Blob != nil {
		t.Fatalf("the jobs resource %+v", c)
	}
	var got struct {
		Jobs []JobArtifacts `json:"jobs"`
	}
	if err := json.Unmarshal([]byte(c.Text), &got); err != nil {
		t.Fatalf("%v: %s", err, c.Text)
	}
	if len(got.Jobs) != 2 || got.Jobs[0].JobID != "j-1" || got.Jobs[1].Artifacts == nil {
		t.Fatalf("jobs %+v", got.Jobs)
	}
	a := got.Jobs[0].Artifacts
	if len(a) != 4 || a[0].URI != "reeve://job/j-1/artifact/stdout.txt" ||
		a[1].URI != "reeve://job/j-1/artifact/out/report%20final.html" || a[1].Name != "out/report final.html" ||
		a[1].Size != 4096 || a[1].MIMEType != "text/html" {
		t.Fatalf("artifacts %+v", a)
	}
	if f.principal.Subject != owner.Subject || !f.principal.Owner {
		t.Fatalf("the backend saw %+v", f.principal)
	}
}

// A text page comes as text, a binary one as blob, each with the paging
// facts in _meta.reeve: size, offset, the whole artifact's sha256, the
// offset of the next page when one remains, and the signed url when the
// backend has one.
func TestArtifactReadsPageByPage(t *testing.T) {
	f := newFakeResources()
	ctx := WithPrincipal(context.Background(), owner, true)
	cs := connect(t, ctx, f)

	res, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://job/j-1/artifact/out/report%20final.html"})
	if err != nil {
		t.Fatal(err)
	}
	c := res.Contents[0]
	if c.Text != "<html>" || c.Blob != nil || c.MIMEType != "text/html" || c.URI != "reeve://job/j-1/artifact/out/report%20final.html" {
		t.Fatalf("a text page %+v", c)
	}
	reeve := reeveMeta(t, res)
	if reeve["size"] != 4096.0 || reeve["offset"] != 0.0 || reeve["sha256"] != "sha256:bb" || reeve["url"] != "/v1/transfer/t-1/file?path=out%2Freport+final.html&exp=1&sig=ff" {
		t.Fatalf("_meta.reeve %v", reeve)
	}
	if _, has := reeve["nextOffset"]; has {
		t.Fatalf("a single-page artifact names a next page: %v", reeve)
	}
	if f.asked[len(f.asked)-1] != "j-1|out/report final.html|0" {
		t.Fatalf("the backend was asked %v", f.asked)
	}

	// The three pages of the binary artifact: the first two name the next
	// one, the last one does not.
	for i, offset := range []int64{0, InlineMax, 2 * InlineMax} {
		res, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{
			URI:  "reeve://job/j-1/artifact/out/blob.bin",
			Meta: mcp.Meta{"reeve": map[string]any{"offset": offset}},
		})
		if err != nil {
			t.Fatalf("page %d: %v", i, err)
		}
		c := res.Contents[0]
		if c.Text != "" || len(c.Blob) == 0 || c.MIMEType != "application/octet-stream" {
			t.Fatalf("page %d %+v", i, c)
		}
		reeve := reeveMeta(t, res)
		if reeve["size"] != float64(3*InlineMax+5) || reeve["offset"] != float64(offset) {
			t.Fatalf("page %d: _meta.reeve %v", i, reeve)
		}
		if i < 2 {
			if reeve["nextOffset"] != float64(offset+InlineMax) {
				t.Fatalf("page %d: _meta.reeve %v", i, reeve)
			}
		} else if _, has := reeve["nextOffset"]; has {
			t.Fatalf("the last page names a next one: %v", reeve)
		}
		if c.URI != "reeve://job/j-1/artifact/out/blob.bin" {
			t.Fatalf("page %d answers for %q", i, c.URI)
		}
	}
}

func reeveMeta(t *testing.T, res *mcp.ReadResourceResult) map[string]any {
	t.Helper()
	if len(res.Contents) != 1 {
		t.Fatalf("contents %+v", res.Contents)
	}
	reeve, ok := res.Meta["reeve"].(map[string]any)
	if !ok {
		t.Fatalf("_meta %v", res.Meta)
	}
	return reeve
}

// An artifact is addressed by a job id and a clean relative path: the
// name may hold slashes and escaped characters, and never a climb, a
// backslash or a NUL. Anything else is -32602 with the reason in data.
func TestArtifactURIIsValidated(t *testing.T) {
	ctx := WithPrincipal(context.Background(), owner, true)
	f := newFakeResources()
	cs := connect(t, ctx, f)
	res, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://job/j-1/artifact/out/report%20final.html"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Contents[0].Text != "<html>" {
		t.Fatalf("an escaped name: %+v", res.Contents[0])
	}
	res, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://job/j-1/artifact/stdout.txt"})
	if err != nil || res.Contents[0].Text != "hello world" {
		t.Fatalf("a plain name: %v %+v", err, res)
	}
	for _, uri := range []string{
		"reeve://job/j-1/artifact/../etc/passwd",
		"reeve://job/j-1/artifact/out/../../x",
		"reeve://job/j-1/artifact/..%2F..%2Fetc%2Fpasswd",
		"reeve://job/j-1/artifact//etc/passwd",
		"reeve://job/j-1/artifact/out\\x",
		"reeve://job/j-1/artifact/",
		"reeve://job/j-1/artifact/%00",
		"reeve://job/../j-1/artifact/stdout.txt",
		"reeve://job/j%2F1/artifact/stdout.txt",
	} {
		_, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri})
		assertRPCError(t, err, wire.CodeInvalidParams)
	}
	// None of them reached the backend; the two good reads above did.
	if len(f.asked) != 2 {
		t.Fatalf("the backend was asked %v", f.asked)
	}
	// A uri outside the template is the SDK's own not-found, -32602 too.
	_, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://job/j-1/stdout.txt"})
	assertRPCError(t, err, wire.CodeInvalidParams)
	if strings.Contains(err.Error(), "artifact") {
		t.Fatalf("an unregistered uri answers with the face's words: %v", err)
	}
}

// The offset a client pages with is a whole number of bytes: a negative, a
// fraction, a string or a number past 2^53 is refused before the backend
// is asked.
func TestReadOffsetIsValidated(t *testing.T) {
	f := newFakeResources()
	ctx := WithPrincipal(context.Background(), owner, true)
	cs := connect(t, ctx, f)
	for _, bad := range []any{-1, 1.5, "10", float64(1 << 54), "0x10", true} {
		_, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{
			URI:  "reeve://job/j-1/artifact/out/blob.bin",
			Meta: mcp.Meta{"reeve": map[string]any{"offset": bad}},
		})
		assertRPCError(t, err, wire.CodeInvalidParams)
	}
	// _meta.reeve that is not an object is refused; a null offset and a
	// key that is not the offset are the first page.
	for _, meta := range []mcp.Meta{{"reeve": "10"}, {"reeve": []any{10}}} {
		_, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://job/j-1/artifact/out/blob.bin", Meta: meta})
		assertRPCError(t, err, wire.CodeInvalidParams)
	}
	if len(f.asked) != 0 {
		t.Fatalf("the backend was asked %v", f.asked)
	}
	for _, meta := range []mcp.Meta{{"reeve": map[string]any{"offset": nil}}, {"reeve": map[string]any{"page": 2}}, {"other": map[string]any{"offset": -1}}} {
		res, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://job/j-1/artifact/out/blob.bin", Meta: meta})
		if err != nil || res.Contents[0].Blob[0] != 0 {
			t.Fatalf("_meta %v: %v %+v", meta, err, res)
		}
	}
	if f.asked[len(f.asked)-1] != "j-1|out/blob.bin|0" {
		t.Fatalf("the backend was asked %v", f.asked)
	}
	// A whole number as a JSON number, however the client spelled it.
	res, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{
		URI:  "reeve://job/j-1/artifact/out/blob.bin",
		Meta: mcp.Meta{"reeve": map[string]any{"offset": json.Number("1048576")}},
	})
	if err != nil || res.Contents[0].Blob[0] != 3 {
		t.Fatalf("a json.Number offset: %v %+v", err, res)
	}
}

// The backend's refusals travel as JSON-RPC errors with reeve's code and
// data, so the reason is readable; an unresolved caller is refused before
// the backend; a backend without the resources half lists nothing and
// reads nothing.
func TestResourceErrors(t *testing.T) {
	ctx := WithPrincipal(context.Background(), owner, true)
	cs := connect(t, ctx, newFakeResources())
	_, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://job/j-1/artifact/out/id_rsa"})
	assertRPCError(t, err, wire.CodePolicyDenied)
	var rpcErr *jsonrpc.Error
	if !errors.As(err, &rpcErr) {
		t.Fatalf("not a jsonrpc error: %T %v", err, err)
	}
	var data wire.ErrorData
	if err := json.Unmarshal(rpcErr.Data, &data); err != nil || data.Reason != "policy_denied" {
		t.Fatalf("data %s: %v", rpcErr.Data, err)
	}
	_, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://job/j-9/artifact/stdout.txt"})
	assertRPCError(t, err, wire.CodeInvalidParams)

	anon := connect(t, context.Background(), newFakeResources())
	_, err = anon.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: ResourceJobsURI})
	assertRPCError(t, err, wire.CodePrincipalUnknown)
	_, err = anon.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: "reeve://job/j-1/artifact/stdout.txt"})
	assertRPCError(t, err, wire.CodePrincipalUnknown)

	bare := connect(t, ctx, &fakeBackend{})
	res, err := bare.ListResources(ctx, &mcp.ListResourcesParams{})
	if err != nil || len(res.Resources) != 0 {
		t.Fatalf("a backend without resources lists %v (%v)", res, err)
	}
	if bare.InitializeResult().Capabilities.Resources != nil {
		t.Fatal("initialize declares resources for a backend without them")
	}
	_, err = bare.ReadResource(ctx, &mcp.ReadResourceParams{URI: ResourceJobsURI})
	assertRPCError(t, err, wire.CodeInvalidParams)
}

func assertRPCError(t *testing.T, err error, code int) {
	t.Helper()
	if err == nil {
		t.Fatalf("no error, wanted %d", code)
	}
	var rpcErr *jsonrpc.Error
	if !errors.As(err, &rpcErr) || rpcErr.Code != int64(code) {
		t.Fatalf("error %T %v, wanted code %d", err, err, code)
	}
}
