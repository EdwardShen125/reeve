package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/transfer"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// putJob registers a job the way the store records a finished one:
// principal is who submitted it and createdAt orders it among the rest.
func putJob(t *testing.T, x xferSrv, id, principal string, createdAt time.Time) {
	t.Helper()
	j := wire.Job{JobID: id, Op: "exec", State: wire.JobCompleted, Principal: principal, CreatedAt: createdAt, UpdatedAt: createdAt}
	if err := x.s.opt.Jobs.PutJob(j); err != nil {
		t.Fatal(err)
	}
}

// putJobState is putJob with the job's state.
func putJobState(t *testing.T, x xferSrv, id, principal, state string, createdAt time.Time) {
	t.Helper()
	j := wire.Job{JobID: id, Op: "exec", State: state, Principal: principal, CreatedAt: createdAt, UpdatedAt: createdAt}
	if err := x.s.opt.Jobs.PutJob(j); err != nil {
		t.Fatal(err)
	}
}

// fileRPC is reeve.resources.file over the given face.
func fileRPC(t *testing.T, h http.Handler, path string, offset int64) (mcpface.FilePage, *wire.Error) {
	t.Helper()
	_, resp := rpc(t, h, "", "reeve.resources.file", map[string]any{"path": path, "offset": offset}, nil)
	if resp.Error != nil {
		return mcpface.FilePage{}, resp.Error
	}
	var page mcpface.FilePage
	if err := resultInto(t, resp, &page); err != nil {
		t.Fatal(err)
	}
	return page, nil
}

// fileRPCErr is fileRPC's error only, for the calls that must fail.
func fileRPCErr(t *testing.T, h http.Handler, path string, offset int64) *wire.Error {
	t.Helper()
	_, e := fileRPC(t, h, path, offset)
	return e
}

// A caller that asks no URL (the stdio proxy, which would only drop it)
// gets none, and nothing is copied for it: page 0 of a file over a page
// opens no pull, so a proxy paging through a large file leaves no
// snapshot on the node.
func TestResourcesFileWithoutTheURLOpensNoPull(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	x.s.opt.Policy = fileRules(t, x, "home://logs/*")
	body := strings.Repeat("y", mcpface.InlineMax+1)
	writeHome(t, "logs/b.log", body, 0o644)
	_, resp := rpc(t, x.ctl, "", "reeve.resources.file", map[string]any{"path": "home://logs/b.log", "offset": 0, "url": false}, nil)
	if resp.Error != nil {
		t.Fatalf("page 0: %+v", resp.Error)
	}
	var page mcpface.FilePage
	if err := resultInto(t, resp, &page); err != nil {
		t.Fatal(err)
	}
	if page.URL != "" || page.Size != int64(len(body)) || page.NextOffset != mcpface.InlineMax || len(page.Text) != mcpface.InlineMax {
		t.Fatalf("page 0 without a url: size %d next %d text %d url %q", page.Size, page.NextOffset, len(page.Text), page.URL)
	}
	if recs := transferRecords(t, x); len(recs) != 0 {
		t.Fatalf("a pull was opened for a page without a url: %v", recs)
	}
}

// fileRules is the fixture's policy with roots added: what a file read
// under the home or by an absolute path needs, as the paths-pull tests
// allow the files they pull.
func fileRules(t *testing.T, x xferSrv, roots ...string) *policy.Engine {
	t.Helper()
	r := xferRulesOver(t, x.home)
	r.Repos = append(r.Repos, roots...)
	return policy.New(r)
}

// transferRecords is what reeve.transfer.list answers the owner: every
// transfer's record as the client sees it.
func transferRecords(t *testing.T, x xferSrv) []map[string]any {
	t.Helper()
	out, e := ownerRPC(t, x, "reeve.transfer.list", nil)
	if e != nil {
		t.Fatal(e)
	}
	recs, _ := out["transfers"].([]any)
	list := make([]map[string]any, 0, len(recs))
	for _, r := range recs {
		list = append(list, r.(map[string]any))
	}
	return list
}

// getFile is a GET of url against the daemon's network face, in process,
// with the headers given.
func getFile(t *testing.T, x xferSrv, url string, header map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, url, nil)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	x.h.ServeHTTP(rec, req)
	return rec
}

// wantFilePage checks a page field by field: never both text and blob,
// and nextOffset and url only where expected.
func wantFilePage(t *testing.T, got, want mcpface.FilePage) {
	t.Helper()
	if got.Size != want.Size || got.Offset != want.Offset || got.NextOffset != want.NextOffset || got.PageSHA256 != want.PageSHA256 || got.MIMEType != want.MIMEType || got.Text != want.Text || !bytes.Equal(got.Blob, want.Blob) {
		t.Fatalf("page: size %d offset %d next %d mime %q text %s blob %d url %q %s\nwant: size %d offset %d next %d mime %q text %s blob %d url %q %s",
			got.Size, got.Offset, got.NextOffset, got.MIMEType, brief(got.Text), len(got.Blob), got.URL, got.PageSHA256,
			want.Size, want.Offset, want.NextOffset, want.MIMEType, brief(want.Text), len(want.Blob), want.URL, want.PageSHA256)
	}
	if got.Text != "" && got.Blob != nil {
		t.Fatalf("a page carries both text %s and a blob", brief(got.Text))
	}
}

// A file under the home by its home:// path reads a page at a time under
// the pull's policy: page 0 is one MiB of text with the file's size, the
// next offset and the page's sha256, and a signed URL that opens a pull
// of the one file as a snapshot, so a GET answers the whole file and a
// Range a 206; a page at an offset carries no URL; the last page names
// no next one. Over the face the two local templates are listed and the
// page reads with its facts in _meta.reeve, no sha256 among them.
func TestResourcesFileReadsAPageUnderHome(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	x.s.opt.Policy = fileRules(t, x, "home://logs/*")
	body := strings.Repeat("x", 2*mcpface.InlineMax+mcpface.InlineMax/2) // 2.5 MiB
	writeHome(t, "logs/a.log", body, 0o644)
	sum := func(s string) string { return digestOfBytes([]byte(s)) }
	mime := wantMIME(".log", "text/plain")

	p0, e := fileRPC(t, x.ctl, "home://logs/a.log", 0)
	if e != nil {
		t.Fatalf("page 0: %+v", e)
	}
	wantFilePage(t, p0, mcpface.FilePage{Size: int64(len(body)), Offset: 0, NextOffset: mcpface.InlineMax, PageSHA256: sum(body[:mcpface.InlineMax]), MIMEType: mime, Text: body[:mcpface.InlineMax]})
	if !strings.HasPrefix(p0.URL, "/v1/transfer/") || !strings.Contains(p0.URL, "/file?path=logs%2Fa.log&exp=") || !strings.Contains(p0.URL, "&sig=") {
		t.Fatalf("url %q", p0.URL)
	}
	// The pull the URL signs is a snapshot, as a pull by paths is: the
	// file may still be written under the download.
	if recs := transferRecords(t, x); len(recs) != 1 || recs[0]["snapshot"] != true {
		t.Fatalf("the transfers %s", short(recs))
	}
	if rec := getFile(t, x, p0.URL, nil); rec.Code != http.StatusOK || rec.Body.String() != body {
		t.Fatalf("GET: %d, %d bytes", rec.Code, rec.Body.Len())
	}
	if rec := getFile(t, x, p0.URL, map[string]string{"Range": "bytes=10-19"}); rec.Code != http.StatusPartialContent || rec.Body.String() != body[10:20] {
		t.Fatalf("GET with a Range: %d, %d bytes", rec.Code, rec.Body.Len())
	}
	// A page at an offset: no URL, the next page named, the page's own sha256.
	p1, e := fileRPC(t, x.ctl, "home://logs/a.log", mcpface.InlineMax)
	if e != nil {
		t.Fatalf("page 1: %+v", e)
	}
	wantFilePage(t, p1, mcpface.FilePage{Size: int64(len(body)), Offset: mcpface.InlineMax, NextOffset: 2 * mcpface.InlineMax, PageSHA256: sum(body[mcpface.InlineMax : 2*mcpface.InlineMax]), MIMEType: mime, Text: body[mcpface.InlineMax : 2*mcpface.InlineMax]})
	// The last page: the rest, and no next one.
	p2, e := fileRPC(t, x.ctl, "home://logs/a.log", 2*mcpface.InlineMax)
	if e != nil {
		t.Fatalf("page 2: %+v", e)
	}
	wantFilePage(t, p2, mcpface.FilePage{Size: int64(len(body)), Offset: 2 * mcpface.InlineMax, PageSHA256: sum(body[2*mcpface.InlineMax:]), MIMEType: mime, Text: body[2*mcpface.InlineMax:]})
	// One transfer, for page 0; the inline pages left their audit rows.
	if recs := transferRecords(t, x); len(recs) != 1 {
		t.Fatalf("the transfers %s", short(recs))
	}
	if row := lastAuditRow(t, x); row.Kind != "transfer" || row.Op != "pull" || row.Outcome != "ok" || !strings.Contains(row.Detail, "home://logs/a.log") {
		t.Fatalf("audit %+v", row)
	}

	// Over the face: the two local templates next to the artifact one,
	// and a page with its facts in _meta.reeve.
	cs := mcpClient(t, x.ctl)
	ctx := context.Background()
	lt, err := cs.ListResourceTemplates(ctx, &mcp.ListResourceTemplatesParams{})
	if err != nil || len(lt.ResourceTemplates) != 3 {
		t.Fatalf("templates %s %v", short(lt), err)
	}
	var templates []string
	for _, tt := range lt.ResourceTemplates {
		templates = append(templates, tt.URITemplate)
	}
	slices.Sort(templates)
	want := []string{mcpface.ResourceArtifactTemplate, mcpface.ResourceFileTemplate, mcpface.ResourceHomeTemplate}
	slices.Sort(want)
	if !slices.Equal(templates, want) {
		t.Fatalf("templates %v, want %v", templates, want)
	}
	res, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://home/logs/a.log"})
	if err != nil {
		t.Fatal(err)
	}
	c := res.Contents[0]
	if c.Text != body[:mcpface.InlineMax] || c.Blob != nil || c.MIMEType != mime || c.URI != "reeve://home/logs/a.log" {
		t.Fatalf("page 0 through the face %s", short(c))
	}
	meta := reeveMeta(t, res)
	if meta["size"] != float64(len(body)) || meta["offset"] != 0.0 || meta["nextOffset"] != float64(mcpface.InlineMax) || meta["pageSha256"] != sum(body[:mcpface.InlineMax]) {
		t.Fatalf("_meta.reeve %v", meta)
	}
	if u, _ := meta["url"].(string); !strings.HasPrefix(u, "/v1/transfer/") {
		t.Fatalf("_meta.reeve %v", meta)
	}
	if _, has := meta["sha256"]; has {
		t.Fatalf("a file page carries a sha256: %v", meta)
	}
	res, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://home/logs/a.log", Meta: mcp.Meta{"reeve": map[string]any{"offset": 2 * mcpface.InlineMax}}})
	if err != nil {
		t.Fatal(err)
	}
	if c = res.Contents[0]; c.Text != body[2*mcpface.InlineMax:] {
		t.Fatalf("the last page through the face %s", short(c))
	}
	if meta = reeveMeta(t, res); meta["offset"] != float64(2*mcpface.InlineMax) || meta["pageSha256"] != sum(body[2*mcpface.InlineMax:]) {
		t.Fatalf("the last page: _meta.reeve %v", meta)
	}
	for _, key := range []string{"nextOffset", "url", "sha256"} {
		if _, has := meta[key]; has {
			t.Fatalf("the last page carries %s: %v", key, meta)
		}
	}
}

// A file outside the home reads by its absolute path: the root it must
// lie under is its own directory, spelled as the policy spells a real
// path, and the page is the file's; a directory outside every root is
// denied as a pull is; a large file by absolute path gets the snapshot's
// URL too, and the signed path is the file's own name.
func TestResourcesFileReadsAnAbsolutePath(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	dir := t.TempDir()
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	x.s.opt.Policy = fileRules(t, x, filepath.ToSlash(real)+"/*")
	if err := os.MkdirAll(filepath.Join(dir, "out"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "out", "b.txt"), []byte("beta\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	abs := filepath.ToSlash(filepath.Join(dir, "out", "b.txt"))
	page, e := fileRPC(t, x.ctl, abs, 0)
	if e != nil {
		t.Fatalf("%s: %+v", abs, e)
	}
	wantFilePage(t, page, mcpface.FilePage{Size: 5, Offset: 0, PageSHA256: digestOfBytes([]byte("beta\n")), MIMEType: "text/plain", Text: "beta\n"})
	// A page at an offset of the same file, by its real path this time.
	page, e = fileRPC(t, x.ctl, filepath.ToSlash(filepath.Join(real, "out", "b.txt")), 3)
	if e != nil {
		t.Fatalf("by the real path: %+v", e)
	}
	wantFilePage(t, page, mcpface.FilePage{Size: 5, Offset: 3, PageSHA256: digestOfBytes([]byte("a\n")), MIMEType: "text/plain", Text: "a\n"})
	// A directory the policy does not cover: the pull's denial, audited.
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, "c.txt"), []byte("gamma"), 0o644); err != nil {
		t.Fatal(err)
	}
	if e := mustErr(t, fileRPCErr(t, x.ctl, filepath.ToSlash(filepath.Join(other, "c.txt")), 0)); e.Code != wire.CodePolicyDenied || e.Data.Rule != "repos.allow" {
		t.Fatalf("outside every root: %+v", e)
	}
	if row := lastAuditRow(t, x); row.Kind != "transfer" || row.Op != "pull" || row.Outcome != "refused" || row.Rule != "repos.allow" {
		t.Fatalf("audit %+v", row)
	}
	// A large one by absolute path: the first page carries the snapshot's
	// URL, naming the file alone, and the whole file downloads.
	big := strings.Repeat("z", mcpface.InlineMax+7)
	if err := os.WriteFile(filepath.Join(dir, "out", "big.log"), []byte(big), 0o644); err != nil {
		t.Fatal(err)
	}
	p0, e := fileRPC(t, x.ctl, filepath.ToSlash(filepath.Join(dir, "out", "big.log")), 0)
	if e != nil {
		t.Fatalf("a large file: %+v", e)
	}
	wantFilePage(t, p0, mcpface.FilePage{Size: int64(len(big)), Offset: 0, NextOffset: mcpface.InlineMax, PageSHA256: digestOfBytes([]byte(big[:mcpface.InlineMax])), MIMEType: wantMIME(".log", "text/plain"), Text: big[:mcpface.InlineMax]})
	if !strings.Contains(p0.URL, "/file?path=big.log&exp=") {
		t.Fatalf("url %q", p0.URL)
	}
	recs := transferRecords(t, x)
	if len(recs) != 1 || recs[0]["snapshot"] != true {
		t.Fatalf("the transfers %s", short(recs))
	}
	if rec := getFile(t, x, p0.URL, nil); rec.Code != http.StatusOK || rec.Body.String() != big {
		t.Fatalf("GET: %d, %d bytes", rec.Code, rec.Body.Len())
	}
}

// A file read refuses what a pull refuses, with the pull's own errors: a
// sensitive name, a directory, a glob, an offset past the end, an empty
// relative path, and a path outside every policy root, each audited
// pull refused where the artifact read audits; nothing is stored; and
// without the transfer surface the dispatcher's gate refuses first.
func TestResourcesFileRefusesWhatAPullRefuses(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	x.s.opt.Policy = fileRules(t, x, "home://logs/*")
	writeHome(t, "logs/a.log", "alpha\n", 0o644)
	writeHome(t, "secrets/.env", "TOKEN=secret\n", 0o600)

	// A sensitive name: the store's rule, naming the path, never read.
	if e := mustErr(t, fileRPCErr(t, x.ctl, "home://secrets/.env", 0)); e.Code != wire.CodePolicyDenied || e.Data.Rule != "transfer.sensitive" || !strings.Contains(e.Message, "home://secrets/.env") {
		t.Errorf("sensitive: %+v", e)
	}
	// A directory is not a file.
	if e := mustErr(t, fileRPCErr(t, x.ctl, "home://logs", 0)); e.Code != wire.CodeInvalidParams || e.Data.Reason != "path" || !strings.Contains(e.Message, "is not a file") {
		t.Errorf("a directory: %+v", e)
	}
	// A glob names no one file: the path is not there, as for a pull.
	if e := mustErr(t, fileRPCErr(t, x.ctl, "home://logs/*.log", 0)); e == nil {
		t.Error("a glob read a page")
	}
	// Offsets that are not inside the file.
	for _, off := range []int64{6, 100, -1} {
		if e := mustErr(t, fileRPCErr(t, x.ctl, "home://logs/a.log", off)); e.Code != wire.CodeInvalidParams || e.Data.Reason != "offset" {
			t.Errorf("offset %d: %+v", off, e)
		}
	}
	// An empty relative path names the home itself: not a file.
	if e := mustErr(t, fileRPCErr(t, x.ctl, "", 0)); e.Code != wire.CodeInvalidParams || e.Data.Reason != "path" || !strings.Contains(e.Message, "is not a file") {
		t.Errorf("an empty path: %+v", e)
	}
	// A path outside every policy root: the pull's denial.
	x.s.opt.Policy = policy.New(policy.Rules{Repos: []string{"home://inbox/*"}, Egress: config.EgressAllow})
	if e := mustErr(t, fileRPCErr(t, x.ctl, "home://logs/a.log", 0)); e.Code != wire.CodePolicyDenied || e.Data.Rule != "repos.allow" {
		t.Errorf("outside every root: %+v", e)
	}
	if e := mustErr(t, fileRPCErr(t, x.ctl, "home://logs/a.log", 3)); e.Code != wire.CodePolicyDenied || e.Data.Rule != "repos.allow" {
		t.Errorf("outside every root, at an offset: %+v", e)
	}
	// Nothing was opened; every audited refusal is a pull's.
	if entries, _ := os.ReadDir(transfer.Dir(x.home)); len(entries) != 0 {
		t.Fatalf("a refused read stored %v", entries)
	}
	var refused int
	for _, row := range auditRows(t, x.home) {
		if row.Kind == "transfer" && row.Op == "pull" && row.Outcome == "refused" {
			refused++
		} else {
			t.Fatalf("audit %+v", row)
		}
	}
	// sensitive, directory, glob, empty, and the two outside the roots;
	// the offset refusals come before anything is read and are not audited.
	if refused != 6 {
		t.Fatalf("%d refusals audited, want 6", refused)
	}
	if rows := auditRows(t, x.home); rows[len(rows)-1].Rule != "repos.allow" || rows[len(rows)-2].Rule != "repos.allow" {
		t.Fatalf("the last refusals %+v", rows[len(rows)-2:])
	}
	// Without the transfer surface: the gate, before any dispatch.
	execOnly := newXferSrv(t, surfaceResolver{subject: "pair:ed19:aaaa", surfaces: []string{policy.SurfaceExec}}, nil)
	if e := mustErr(t, fileRPCErr(t, execOnly.h, "home://logs/a.log", 0)); e.Code != wire.CodePolicyDenied || e.Data.Reason != "surface.transfer" || e.Data.Rule != "surface.transfer" {
		t.Fatalf("exec-only: %+v", e)
	}
	if rows := auditRows(t, execOnly.home); len(rows) != 0 {
		t.Fatalf("the gate audited %+v", rows)
	}
}

// A running job's artifact is signed as a snapshot, as a pull by job
// signs it: the first page's URL answers a Range with a 206 and the
// record is a snapshot, so the download is the manifest's bytes whatever
// the job writes afterwards; an ended job's artifact stays in place, no
// snapshot record.
func TestResourcesReadOfARunningJobsArtifactSignsASnapshot(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	big := bytes.Repeat([]byte{'y'}, 2*mcpface.InlineMax)
	writeArtifact(t, x.home, "j-run/out/big.log", string(big), 0o644)
	putJobState(t, x, "j-run", identity.Owner.Subject, wire.JobWorking, time.Now())
	p0, e := readRPC(t, x.ctl, "j-run", "out/big.log", 0)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.HasPrefix(p0.URL, "/v1/transfer/") {
		t.Fatalf("url %q", p0.URL)
	}
	recs := transferRecords(t, x)
	if len(recs) != 1 || recs[0]["snapshot"] != true {
		t.Fatalf("a running job's artifact %s", short(recs))
	}
	if src, _ := recs[0]["source"].(string); !strings.Contains(src, "snap") {
		t.Fatalf("the snapshot's source %q", src)
	}
	if rec := getFile(t, x, p0.URL, map[string]string{"Range": "bytes=10-19"}); rec.Code != http.StatusPartialContent || !bytes.Equal(rec.Body.Bytes(), big[10:20]) {
		t.Fatalf("GET with a Range: %d, %d bytes", rec.Code, rec.Body.Len())
	}
	if rec := getFile(t, x, p0.URL, nil); rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), big) {
		t.Fatalf("GET: %d, %d bytes", rec.Code, rec.Body.Len())
	}
	// An ended job's artifact: immutable, read in place, no snapshot.
	writeArtifact(t, x.home, "j-done/out/big.log", string(big), 0o644)
	putJob(t, x, "j-done", identity.Owner.Subject, time.Now())
	p0, e = readRPC(t, x.ctl, "j-done", "out/big.log", 0)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.HasPrefix(p0.URL, "/v1/transfer/") {
		t.Fatalf("url %q", p0.URL)
	}
	recs = transferRecords(t, x)
	if len(recs) != 2 {
		t.Fatalf("the transfers %s", short(recs))
	}
	for _, r := range recs {
		src, _ := r["source"].(string)
		if strings.Contains(src, "j-done") && r["snapshot"] == true {
			t.Fatalf("an ended job's artifact was snapshotted: %s", short(r))
		}
	}
	if rec := getFile(t, x, p0.URL, map[string]string{"Range": "bytes=10-19"}); rec.Code != http.StatusPartialContent || !bytes.Equal(rec.Body.Bytes(), big[10:20]) {
		t.Fatalf("GET with a Range: %d, %d bytes", rec.Code, rec.Body.Len())
	}
}

// listRPC is reeve.resources.list over the given face.
func listRPC(t *testing.T, h http.Handler, jobID string) (resourcesListResult, *wire.Error) {
	t.Helper()
	_, resp := rpc(t, h, "", "reeve.resources.list", map[string]any{"jobId": jobID}, nil)
	if resp.Error != nil {
		return resourcesListResult{}, resp.Error
	}
	var out resourcesListResult
	if err := resultInto(t, resp, &out); err != nil {
		t.Fatal(err)
	}
	return out, nil
}

// readRPC is reeve.resources.read over the given face.
func readRPC(t *testing.T, h http.Handler, jobID, name string, offset int64) (mcpface.ArtifactPage, *wire.Error) {
	t.Helper()
	_, resp := rpc(t, h, "", "reeve.resources.read", map[string]any{"jobId": jobID, "name": name, "offset": offset}, nil)
	if resp.Error != nil {
		return mcpface.ArtifactPage{}, resp.Error
	}
	var page mcpface.ArtifactPage
	if err := resultInto(t, resp, &page); err != nil {
		t.Fatal(err)
	}
	return page, nil
}

// jobIDs is the list's order.
func jobIDs(list resourcesListResult) []string {
	out := make([]string, 0, len(list.Jobs))
	for _, j := range list.Jobs {
		out = append(out, j.JobID)
	}
	return out
}

// extMIME is what the system's mime package says of name's extension,
// without parameters: the rule the daemon follows.
func extMIME(name string) string {
	t := mime.TypeByExtension(filepath.Ext(name))
	return strings.TrimSpace(strings.SplitN(t, ";", 2)[0])
}

// wantPage checks a page field by field: never both text and blob, and
// nextOffset and url only where expected.
func wantPage(t *testing.T, got, want mcpface.ArtifactPage) {
	t.Helper()
	if got.Size != want.Size || got.Offset != want.Offset || got.NextOffset != want.NextOffset || got.SHA256 != want.SHA256 || got.MIMEType != want.MIMEType || got.Text != want.Text || !bytes.Equal(got.Blob, want.Blob) {
		t.Fatalf("page: size %d offset %d next %d mime %q text %s blob %d url %q %s\nwant: size %d offset %d next %d mime %q text %s blob %d url %q %s",
			got.Size, got.Offset, got.NextOffset, got.MIMEType, brief(got.Text), len(got.Blob), got.URL, got.SHA256,
			want.Size, want.Offset, want.NextOffset, want.MIMEType, brief(want.Text), len(want.Blob), want.URL, want.SHA256)
	}
	if got.Text != "" && got.Blob != nil {
		t.Fatalf("a page carries both text %s and a blob", brief(got.Text))
	}
}

// brief is a text for a failure message: a page can be a megabyte, and a
// log line that size stalls the runner reading it (a CI job that looks
// hung for the better part of an hour).
func brief(s string) string {
	if len(s) <= 256 {
		return fmt.Sprintf("%q", s)
	}
	return fmt.Sprintf("%.60q... (%d bytes)", s, len(s))
}

// short is a value for a failure message: its JSON, cut at 2 KiB.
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

// wantMIME is what a page's MIME type is for a file of that extension:
// the system's type when it knows one, else the fallback.
func wantMIME(ext, fallback string) string {
	if t := mime.TypeByExtension(ext); t != "" {
		if i := strings.IndexByte(t, ';'); i >= 0 {
			t = strings.TrimSpace(t[:i])
		}
		return t
	}
	return fallback
}

// reeveMeta is _meta.reeve of a resources/read answer.
func reeveMeta(t *testing.T, res *mcp.ReadResourceResult) map[string]any {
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

// faceError is the reeve error data a failed resources/read carries as a
// JSON-RPC error.
func faceError(t *testing.T, err error, code int) wire.ErrorData {
	t.Helper()
	var rpcErr *jsonrpc.Error
	if !errors.As(err, &rpcErr) || rpcErr.Code != int64(code) {
		t.Fatalf("error %T %v, wanted code %d", err, err, code)
	}
	var data wire.ErrorData
	if err := json.Unmarshal(rpcErr.Data, &data); err != nil {
		t.Fatalf("data %s: %v", rpcErr.Data, err)
	}
	return data
}

// By job id the list is that one job with the files it left, sensitive
// names left out and the uri for the face to fill; a job with none is
// listed with none; an unknown job is invalid_params. Without a job id it
// is the caller's jobs with artifacts, the most recent first.
func TestResourcesListShowsAJobsArtifactsWithoutSecrets(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	writeArtifact(t, x.home, "j-1/out/a.txt", "alpha", 0o644)
	writeArtifact(t, x.home, "j-1/out/deep/b.bin", "beta", 0o644)
	writeArtifact(t, x.home, "j-1/out/report.html", "<html>", 0o644)
	writeArtifact(t, x.home, "j-1/out/notes.zzz", "zz", 0o644)
	writeArtifact(t, x.home, "j-1/out/.env", "TOKEN=secret\n", 0o600)
	writeArtifact(t, x.home, "j-1/out/.env.local", "X=1", 0o600)
	writeArtifact(t, x.home, "j-1/out/id_rsa", "key", 0o600)
	writeArtifact(t, x.home, "j-1/out/.ssh/config", "host", 0o600)
	putJob(t, x, "j-1", identity.Owner.Subject, time.Now())
	putJob(t, x, "j-2", identity.Owner.Subject, time.Now())

	got, e := listRPC(t, x.ctl, "j-1")
	if e != nil {
		t.Fatal(e)
	}
	if len(got.Jobs) != 1 || got.Jobs[0].JobID != "j-1" || got.Jobs[0].State != wire.JobCompleted {
		t.Fatalf("jobs %+v", got.Jobs)
	}
	arts := got.Jobs[0].Artifacts
	var names []string
	for _, a := range arts {
		names = append(names, a.Name)
	}
	if g := strings.Join(names, ","); g != "out/a.txt,out/deep/b.bin,out/notes.zzz,out/report.html" {
		t.Fatalf("artifacts %s", g)
	}
	byName := map[string]mcpface.Artifact{}
	for _, a := range arts {
		byName[a.Name] = a
		if a.URI != "" {
			t.Errorf("%s: the daemon fills the uri %q; the face does", a.Name, a.URI)
		}
		if a.MIMEType != extMIME(a.Name) {
			t.Errorf("%s: mimeType %q, by extension %q", a.Name, a.MIMEType, extMIME(a.Name))
		}
	}
	if a := byName["out/report.html"]; a.Size != 6 || a.MIMEType != "text/html" {
		t.Errorf("report.html %+v", a)
	}
	if a := byName["out/notes.zzz"]; a.Size != 2 || a.MIMEType != "" {
		t.Errorf("an unknown extension %+v", a)
	}
	if a := byName["out/deep/b.bin"]; a.Size != 4 {
		t.Errorf("b.bin %+v", a)
	}

	// A job with no artifacts: one job, an empty list.
	got, e = listRPC(t, x.ctl, "j-2")
	if e != nil || len(got.Jobs) != 1 || got.Jobs[0].JobID != "j-2" || got.Jobs[0].Artifacts == nil || len(got.Jobs[0].Artifacts) != 0 {
		t.Fatalf("j-2: %+v %v", got, e)
	}

	// The caller's jobs: those with artifacts, the most recent first; an
	// absent jobId is the same as "".
	writeArtifact(t, x.home, "j-0/only.txt", "x", 0o644)
	putJob(t, x, "j-0", identity.Owner.Subject, time.Now().Add(-time.Hour))
	got, e = listRPC(t, x.ctl, "")
	if e != nil || strings.Join(jobIDs(got), ",") != "j-1,j-0" {
		t.Fatalf("the caller's jobs %v %v", jobIDs(got), e)
	}
	_, resp := rpc(t, x.ctl, "", "reeve.resources.list", nil, nil)
	var absent resourcesListResult
	if resp.Error != nil || resultInto(t, resp, &absent) != nil || strings.Join(jobIDs(absent), ",") != "j-1,j-0" {
		t.Fatalf("without jobId: %+v %v", resp.Result, resp.Error)
	}

	// An unknown job, and an id that is not one.
	for _, id := range []string{"j-404", "../../x"} {
		if _, e := listRPC(t, x.ctl, id); e == nil || e.Code != wire.CodeInvalidParams || e.Data.Reason != "jobId" {
			t.Errorf("%s: %+v", id, e)
		}
	}
}

// At most 50 jobs, the most recent first: the 51st, the oldest, is not
// listed.
func TestResourcesListCapsAtFiftyJobs(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	base := time.Now().Add(-2 * time.Hour)
	for i := range 51 {
		id := fmt.Sprintf("j-%03d", i)
		writeArtifact(t, x.home, id+"/out.txt", id, 0o644)
		putJob(t, x, id, identity.Owner.Subject, base.Add(time.Duration(i)*time.Minute))
	}
	// A job with nothing and one by another principal do not count.
	putJob(t, x, "j-999", identity.Owner.Subject, time.Now())
	writeArtifact(t, x.home, "j-998/out.txt", "theirs", 0o644)
	putJob(t, x, "j-998", "pair:ed19:bbbb", time.Now())

	got, e := listRPC(t, x.ctl, "")
	if e != nil {
		t.Fatal(e)
	}
	ids := jobIDs(got)
	if len(ids) != 50 || ids[0] != "j-998" || ids[1] != "j-050" || ids[49] != "j-002" {
		t.Fatalf("%d jobs: %s .. %s", len(ids), ids[0], ids[len(ids)-1])
	}
	if len(got.Jobs[0].Artifacts) != 1 || got.Jobs[0].Artifacts[0].Name != "out.txt" || got.Jobs[0].Artifacts[0].Size != 6 {
		t.Fatalf("the newest job's artifacts %+v", got.Jobs[0].Artifacts)
	}
	for _, id := range ids {
		if id == "j-001" || id == "j-000" || id == "j-999" {
			t.Fatalf("the oldest jobs are listed: %s", strings.Join(ids, ","))
		}
	}
}

// A paired principal with the transfer surface sees only the jobs it
// submitted; the owner sees every one; without the surface the list and
// the read are refused at the dispatcher's gate; a policy that does not
// cover the job's directory denies the list as it denies a pull, audited.
func TestResourcesListSurfaceAndOwnJobsOnly(t *testing.T) {
	now := time.Now()
	x := newXferSrv(t, surfaceResolver{subject: "pair:ed19:aaaa", surfaces: []string{policy.SurfaceTransfer}}, nil)
	writeArtifact(t, x.home, "j-mine/out/a.txt", "mine", 0o644)
	putJob(t, x, "j-mine", "pair:ed19:aaaa", now)
	writeArtifact(t, x.home, "j-owner/out/a.txt", "owners", 0o644)
	putJob(t, x, "j-owner", identity.Owner.Subject, now.Add(-time.Minute))
	writeArtifact(t, x.home, "j-other/out/a.txt", "theirs", 0o644)
	putJob(t, x, "j-other", "pair:ed19:bbbb", now.Add(-2*time.Minute))
	putJob(t, x, "j-empty", "pair:ed19:aaaa", now.Add(-3*time.Minute))

	got, e := listRPC(t, x.h, "")
	if e != nil {
		t.Fatal(e)
	}
	if ids := jobIDs(got); len(ids) != 1 || ids[0] != "j-mine" {
		t.Fatalf("the paired principal's list %v", ids)
	}
	if len(got.Jobs[0].Artifacts) != 1 || got.Jobs[0].Artifacts[0].Name != "out/a.txt" {
		t.Fatalf("artifacts %+v", got.Jobs[0].Artifacts)
	}
	got, e = listRPC(t, x.ctl, "")
	if e != nil || strings.Join(jobIDs(got), ",") != "j-mine,j-owner,j-other" {
		t.Fatalf("the owner's list %v %v", jobIDs(got), e)
	}

	// A policy without the jobs' roots: the pull's denial, audited as one.
	x.s.opt.Policy = policy.New(policy.Rules{Repos: []string{"home://inbox/*"}, Egress: config.EgressAllow})
	if _, e := listRPC(t, x.h, "j-mine"); e == nil || e.Code != wire.CodePolicyDenied || e.Data.Rule != "repos.allow" {
		t.Fatalf("outside the roots: %+v", e)
	}
	if _, e := readRPC(t, x.h, "j-mine", "out/a.txt", 0); e == nil || e.Code != wire.CodePolicyDenied || e.Data.Rule != "repos.allow" {
		t.Fatalf("read outside the roots: %+v", e)
	}
	rows := auditRows(t, x.home)
	if len(rows) != 2 {
		t.Fatalf("audit %+v", rows)
	}
	for _, row := range rows {
		if row.Kind != "transfer" || row.Op != "pull" || row.Outcome != "refused" || row.Rule != "repos.allow" || row.Principal != "pair:ed19:aaaa" {
			t.Fatalf("audit %+v", row)
		}
	}

	// Without the transfer surface: the gate, before any dispatch.
	execOnly := newXferSrv(t, surfaceResolver{subject: "pair:ed19:aaaa", surfaces: []string{policy.SurfaceExec}}, nil)
	writeArtifact(t, x.home, "j-mine/out/a.txt", "mine", 0o644)
	putJob(t, execOnly, "j-mine", "pair:ed19:aaaa", now)
	for _, e := range []*wire.Error{mustErr(t, listRPCErr(t, execOnly.h, "")), mustErr(t, readRPCErr(t, execOnly.h, "j-mine", "out/a.txt", 0))} {
		if e.Code != wire.CodePolicyDenied || e.Data.Reason != "surface.transfer" || e.Data.Rule != "surface.transfer" {
			t.Fatalf("exec-only: %+v", e)
		}
	}
	if rows := auditRows(t, execOnly.home); len(rows) != 0 {
		t.Fatalf("the gate audited %+v", rows)
	}
}

// mustErr is the error of a call that must fail.
func mustErr(t *testing.T, e *wire.Error) *wire.Error {
	t.Helper()
	if e == nil {
		t.Fatal("the call succeeded")
	}
	return e
}

// listRPCErr is listRPC's error only, for the calls that must fail.
func listRPCErr(t *testing.T, h http.Handler, jobID string) *wire.Error {
	t.Helper()
	_, e := listRPC(t, h, jobID)
	return e
}

// A text page: Text set, Blob nil, the sha256 of the whole file, no
// nextOffset when the rest fits; an empty file reads as an empty page at
// offset 0; an offset past the end, negative or nonzero on an empty file
// is invalid_params offset.
func TestResourcesReadAnswersATextPage(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	body := "hello, artifact\n"
	writeArtifact(t, x.home, "j-1/out/a.txt", body, 0o644)
	writeArtifact(t, x.home, "j-1/out/empty.txt", "", 0o644)
	writeArtifact(t, x.home, "j-1/out/README", "plain\n", 0o644)
	writeArtifact(t, x.home, "j-1/out/sub/deep/notes.txt", "déjà vu\n", 0o644)
	putJob(t, x, "j-1", identity.Owner.Subject, time.Now())
	sum := digestOfBytes([]byte(body))

	page, e := readRPC(t, x.ctl, "j-1", "out/a.txt", 0)
	if e != nil {
		t.Fatal(e)
	}
	wantPage(t, page, mcpface.ArtifactPage{Size: 16, Offset: 0, SHA256: sum, MIMEType: "text/plain", Text: body})
	// An offset inside the file: the rest, and no next page.
	page, e = readRPC(t, x.ctl, "j-1", "out/a.txt", 7)
	if e != nil {
		t.Fatal(e)
	}
	wantPage(t, page, mcpface.ArtifactPage{Size: 16, Offset: 7, SHA256: sum, MIMEType: "text/plain", Text: "artifact\n"})
	// A name with directories, and a UTF-8 page.
	page, e = readRPC(t, x.ctl, "j-1", "out/sub/deep/notes.txt", 0)
	if e != nil {
		t.Fatal(e)
	}
	wantPage(t, page, mcpface.ArtifactPage{Size: 10, Offset: 0, SHA256: digestOfBytes([]byte("déjà vu\n")), MIMEType: "text/plain", Text: "déjà vu\n"})
	// No extension: a text page is text/plain.
	page, e = readRPC(t, x.ctl, "j-1", "out/README", 0)
	if e != nil {
		t.Fatal(e)
	}
	wantPage(t, page, mcpface.ArtifactPage{Size: 6, Offset: 0, SHA256: digestOfBytes([]byte("plain\n")), MIMEType: "text/plain", Text: "plain\n"})
	// An empty file: an empty page at 0, neither text nor blob.
	page, e = readRPC(t, x.ctl, "j-1", "out/empty.txt", 0)
	if e != nil {
		t.Fatal(e)
	}
	wantPage(t, page, mcpface.ArtifactPage{Size: 0, Offset: 0, SHA256: digestOfBytes(nil), MIMEType: "text/plain"})
	if page.Text != "" || page.Blob != nil {
		t.Fatalf("an empty page carries %q %v", page.Text, page.Blob)
	}
	// Offsets that are not inside the file.
	for _, c := range []struct {
		name string
		off  int64
	}{{"out/a.txt", 16}, {"out/a.txt", 100}, {"out/a.txt", -1}, {"out/empty.txt", 1}} {
		if e := mustErr(t, readRPCErr(t, x.ctl, "j-1", c.name, c.off)); e.Code != wire.CodeInvalidParams || e.Data.Reason != "offset" {
			t.Errorf("%s@%d: %+v", c.name, c.off, e)
		}
	}
	// Every good read left an audit row, and no transfer: nothing was
	// large enough to sign.
	if entries, _ := os.ReadDir(transfer.Dir(x.home)); len(entries) != 0 {
		t.Fatalf("an inline read stored %v", entries)
	}
	if row := lastAuditRow(t, x); row.Kind != "transfer" || row.Op != "pull" || row.Outcome != "ok" || row.Principal != identity.Owner.Subject || !strings.Contains(row.Detail, "out/empty.txt") {
		t.Fatalf("audit %+v", row)
	}
}

// readRPCErr is readRPC's error only, for the calls that must fail.
func readRPCErr(t *testing.T, h http.Handler, jobID, name string, offset int64) *wire.Error {
	t.Helper()
	_, e := readRPC(t, h, jobID, name, offset)
	return e
}

// A binary file of three pages: page 0 is a full page with the next
// offset and a signed URL that downloads the whole file; page 1 has the
// next offset and no URL; the last has neither; the sha256 is the whole
// file's on every page.
func TestResourcesReadPagesABinaryFile(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	body := bytes.Repeat([]byte{0xff}, 2*mcpface.InlineMax+5)
	writeArtifact(t, x.home, "j-1/out/blob.bin", string(body), 0o644)
	putJob(t, x, "j-1", identity.Owner.Subject, time.Now())
	sum := digestOfBytes(body)

	p0, e := readRPC(t, x.ctl, "j-1", "out/blob.bin", 0)
	if e != nil {
		t.Fatal(e)
	}
	if p0.Size != int64(len(body)) || p0.Offset != 0 || p0.NextOffset != mcpface.InlineMax || p0.SHA256 != sum || p0.Text != "" || !bytes.Equal(p0.Blob, body[:mcpface.InlineMax]) {
		t.Fatalf("page 0: size %d offset %d next %d text %q blob %d sum %s", p0.Size, p0.Offset, p0.NextOffset, p0.Text, len(p0.Blob), p0.SHA256)
	}
	if p0.MIMEType != "application/octet-stream" {
		t.Fatalf("mime %q", p0.MIMEType)
	}
	// The URL is the daemon's signed file route, relative, and it serves
	// the whole file to a plain client.
	if !strings.HasPrefix(p0.URL, "/v1/transfer/") || !strings.Contains(p0.URL, "/file?path=out%2Fblob.bin&exp=") || !strings.Contains(p0.URL, "&sig=") {
		t.Fatalf("url %q", p0.URL)
	}
	srv := httptest.NewServer(x.h)
	t.Cleanup(srv.Close)
	resp, err := http.Get(srv.URL + p0.URL) //nolint:gosec // a test server
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Equal(got, body) {
		t.Fatalf("download: %d, %d bytes", resp.StatusCode, len(got))
	}
	// A page at an offset has no URL, and names the next page.
	p1, e := readRPC(t, x.ctl, "j-1", "out/blob.bin", mcpface.InlineMax)
	if e != nil {
		t.Fatal(e)
	}
	wantPage(t, p1, mcpface.ArtifactPage{Size: int64(len(body)), Offset: mcpface.InlineMax, NextOffset: 2 * mcpface.InlineMax, SHA256: sum, MIMEType: "application/octet-stream", Blob: body[mcpface.InlineMax : 2*mcpface.InlineMax]})
	p2, e := readRPC(t, x.ctl, "j-1", "out/blob.bin", 2*mcpface.InlineMax)
	if e != nil {
		t.Fatal(e)
	}
	wantPage(t, p2, mcpface.ArtifactPage{Size: int64(len(body)), Offset: 2 * mcpface.InlineMax, SHA256: sum, MIMEType: "application/octet-stream", Blob: body[2*mcpface.InlineMax:]})
	// Past the end: invalid_params offset, before anything is read.
	for _, off := range []int64{int64(len(body)), int64(len(body)) + 1, -1} {
		if e := mustErr(t, readRPCErr(t, x.ctl, "j-1", "out/blob.bin", off)); e.Code != wire.CodeInvalidParams || e.Data.Reason != "offset" {
			t.Errorf("offset %d: %+v", off, e)
		}
	}
	// One transfer was opened, for page 0, and nothing else.
	if entries, _ := os.ReadDir(transfer.Dir(x.home)); len(entries) != 1 {
		t.Fatalf("the transfers dir holds %v", entries)
	}
	if row := lastAuditRow(t, x); row.Kind != "transfer" || row.Op != "pull" || row.Outcome != "ok" || !strings.Contains(row.Detail, "out/blob.bin") {
		t.Fatalf("audit %+v", row)
	}
}

// An unknown job, a name that climbs or is not a clean relative path, a
// directory, a missing file, a link out of the job's directory and a
// sensitive name are each refused with the pull's own refusal, and the
// file behind a refused name is never read.
func TestResourcesReadRefusesClimbsSecretsAndUnknownJobs(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	writeArtifact(t, x.home, "j-1/out/a.txt", "alpha", 0o644)
	writeArtifact(t, x.home, "j-1/out/.env", "TOKEN=secret\n", 0o600)
	writeArtifact(t, x.home, "j-1/out/keys/server.pem", "pem", 0o600)
	writeHome(t, "private/secret.txt", "s", 0o600)
	// Where ../x lands: unreadable, so a read of it would fail otherwise
	// than by the refusal expected here.
	writeArtifact(t, x.home, "x", "outside", 0o644)
	if runtime.GOOS != "windows" {
		if err := os.Chmod(filepath.Join(x.home, "artifacts", "x"), 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(filepath.Join(x.home, "artifacts", "x"), 0o644) })
	}
	linked := true
	if err := os.Symlink(homePath(t, "private/secret.txt"), filepath.Join(x.home, "artifacts", "j-1", "out", "escape.txt")); err != nil {
		linked = false
		t.Logf("no symlink: %v", err)
	} else {
		t.Cleanup(func() { _ = os.Remove(filepath.Join(x.home, "artifacts", "j-1", "out", "escape.txt")) })
	}
	putJob(t, x, "j-1", identity.Owner.Subject, time.Now())

	// An unknown job, and an id that is not one.
	for _, id := range []string{"j-404", "../../x", ""} {
		if e := mustErr(t, readRPCErr(t, x.ctl, id, "out/a.txt", 0)); e.Code != wire.CodeInvalidParams || e.Data.Reason != "jobId" {
			t.Errorf("%s: %+v", id, e)
		}
	}
	// Names that are not clean relative paths: refused by the name rule,
	// before anything is resolved or read.
	for _, name := range []string{"../x", "a/../../x", "/out/a.txt", "out//a.txt", "./out/a.txt", "out/..", "out/../out/a.txt", "out\\a.txt", "out/\x00", ""} {
		if e := mustErr(t, readRPCErr(t, x.ctl, "j-1", name, 0)); e.Code != wire.CodeInvalidParams || e.Data.Reason != "name" {
			t.Errorf("%q: %+v", name, e)
		}
	}
	// The same file under a name that climbs: the climb is what is
	// refused, as invalid_params, not the read of an unreadable file.
	if e := mustErr(t, readRPCErr(t, x.ctl, "j-1", "../x", 0)); e.Data.Reason != "name" || !strings.Contains(e.Message, "../x") {
		t.Errorf("../x: %+v", e)
	}
	// A directory is not a file; a missing file is outside the roots, as
	// for a pull.
	if e := mustErr(t, readRPCErr(t, x.ctl, "j-1", "out", 0)); e.Code != wire.CodeInvalidParams {
		t.Errorf("a directory: %+v", e)
	}
	if e := mustErr(t, readRPCErr(t, x.ctl, "j-1", "out/missing.txt", 0)); e.Code != wire.CodePolicyDenied || e.Data.Rule != "repos.allow" {
		t.Errorf("a missing file: %+v", e)
	}
	if linked {
		if e := mustErr(t, readRPCErr(t, x.ctl, "j-1", "out/escape.txt", 0)); e.Code != wire.CodePolicyDenied || e.Data.Rule != "repos.allow" {
			t.Errorf("a link out of the job's directory: %+v", e)
		}
		// The list leaves the link out, as it leaves a secret, and still
		// answers: the job's one artifact is out/a.txt.
		got, e := listRPC(t, x.ctl, "j-1")
		if e != nil {
			t.Fatalf("the list with a link out: %+v", e)
		}
		if len(got.Jobs) != 1 || len(got.Jobs[0].Artifacts) != 1 || got.Jobs[0].Artifacts[0].Name != "out/a.txt" {
			t.Fatalf("the list with a link out: %+v", got.Jobs)
		}
	}
	// Sensitive names: the store's rule, naming the path.
	for _, name := range []string{"out/.env", "out/keys/server.pem"} {
		if e := mustErr(t, readRPCErr(t, x.ctl, "j-1", name, 0)); e.Code != wire.CodePolicyDenied || e.Data.Rule != "transfer.sensitive" || !strings.Contains(e.Message, name) {
			t.Errorf("%s: %+v", name, e)
		}
	}
	// Nothing was opened, and every refusal is audited as a pull's.
	if entries, _ := os.ReadDir(transfer.Dir(x.home)); len(entries) != 0 {
		t.Fatalf("a refused read stored %v", entries)
	}
	var refused int
	for _, row := range auditRows(t, x.home) {
		if row.Kind == "transfer" && row.Op == "pull" && row.Outcome == "refused" {
			refused++
		} else {
			t.Fatalf("audit %+v", row)
		}
	}
	if refused == 0 {
		t.Fatal("no refusal was audited")
	}
	if row := lastAuditRow(t, x); row.Rule != "transfer.sensitive" {
		t.Fatalf("audit %+v", row)
	}
}

// Over the MCP face: resources/list answers the one resource and
// resources/templates/list the artifact template and the two local file
// templates; reeve://jobs reads as the jobs
// with the uris the face filled; a page reads as text or blob with its
// facts in _meta.reeve, page by page; the backend's refusals come back
// as JSON-RPC errors with reeve's code and data.
func TestMCPResourcesListAndReadThroughTheFace(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	writeArtifact(t, x.home, "j-1/out/a.txt", "alpha", 0o644)
	writeArtifact(t, x.home, "j-1/out/.env", "TOKEN=secret\n", 0o600)
	big := bytes.Repeat([]byte{0xfe}, mcpface.InlineMax+3)
	writeArtifact(t, x.home, "j-1/out/blob.bin", string(big), 0o644)
	putJob(t, x, "j-1", identity.Owner.Subject, time.Now())
	cs := mcpClient(t, x.ctl)
	ctx := context.Background()

	lr, err := cs.ListResources(ctx, &mcp.ListResourcesParams{})
	if err != nil || len(lr.Resources) != 1 || lr.Resources[0].URI != mcpface.ResourceJobsURI {
		t.Fatalf("resources %+v %v", lr, err)
	}
	lt, err := cs.ListResourceTemplates(ctx, &mcp.ListResourceTemplatesParams{})
	var templates []string
	for _, tt := range lt.ResourceTemplates {
		templates = append(templates, tt.URITemplate)
	}
	slices.Sort(templates)
	// The artifact template and the two local file ones, in the SDK's sorted order.
	if want := []string{mcpface.ResourceFileTemplate, mcpface.ResourceHomeTemplate, mcpface.ResourceArtifactTemplate}; err != nil || !slices.Equal(templates, want) {
		t.Fatalf("templates %v %v, want %v", templates, err, want)
	}
	if cs.InitializeResult().Capabilities.Resources == nil {
		t.Fatal("initialize does not declare the resources capability")
	}

	// reeve://jobs: the jobs with their artifacts, the secrets left out,
	// each artifact with the uri it is read by.
	res, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: mcpface.ResourceJobsURI})
	if err != nil {
		t.Fatal(err)
	}
	c := res.Contents[0]
	if len(res.Contents) != 1 || c.MIMEType != "application/json" || c.Blob != nil {
		t.Fatalf("the jobs resource %s", short(c))
	}
	var got struct {
		Jobs []mcpface.JobArtifacts `json:"jobs"`
	}
	if err := json.Unmarshal([]byte(c.Text), &got); err != nil {
		t.Fatalf("%v: %s", err, c.Text)
	}
	if len(got.Jobs) != 1 || got.Jobs[0].JobID != "j-1" || len(got.Jobs[0].Artifacts) != 2 {
		t.Fatalf("jobs %s", c.Text)
	}
	if a := got.Jobs[0].Artifacts; a[0].Name != "out/a.txt" || a[0].URI != "reeve://job/j-1/artifact/out/a.txt" || a[1].URI != "reeve://job/j-1/artifact/out/blob.bin" {
		t.Fatalf("artifacts %+v", a)
	}

	// A text page: Text, its facts in _meta.reeve, no next page and no
	// url for a page that stands alone.
	res, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://job/j-1/artifact/out/a.txt"})
	if err != nil {
		t.Fatal(err)
	}
	c = res.Contents[0]
	if c.Text != "alpha" || c.Blob != nil || c.MIMEType != "text/plain" || c.URI != "reeve://job/j-1/artifact/out/a.txt" {
		t.Fatalf("a text page %s", short(c))
	}
	meta := reeveMeta(t, res)
	if meta["size"] != 5.0 || meta["offset"] != 0.0 || meta["sha256"] != digestOfBytes([]byte("alpha")) {
		t.Fatalf("_meta.reeve %v", meta)
	}
	if _, has := meta["nextOffset"]; has {
		t.Fatalf("a single page names a next one: %v", meta)
	}
	if _, has := meta["url"]; has {
		t.Fatalf("a small artifact carries a url: %v", meta)
	}

	// The binary one, two pages: the first names the next and the signed
	// url; the last names neither.
	res, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://job/j-1/artifact/out/blob.bin"})
	if err != nil {
		t.Fatal(err)
	}
	c = res.Contents[0]
	meta = reeveMeta(t, res)
	if c.Text != "" || !bytes.Equal(c.Blob, big[:mcpface.InlineMax]) || c.MIMEType != "application/octet-stream" {
		t.Fatalf("page 0 %s", short(c))
	}
	if meta["size"] != float64(len(big)) || meta["offset"] != 0.0 || meta["nextOffset"] != float64(mcpface.InlineMax) || meta["sha256"] != digestOfBytes(big) {
		t.Fatalf("page 0: _meta.reeve %v", meta)
	}
	if u, _ := meta["url"].(string); !strings.HasPrefix(u, "/v1/transfer/") || !strings.Contains(u, "sig=") {
		t.Fatalf("page 0: url %v", meta)
	}
	res, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{
		URI:  "reeve://job/j-1/artifact/out/blob.bin",
		Meta: mcp.Meta{"reeve": map[string]any{"offset": mcpface.InlineMax}},
	})
	if err != nil {
		t.Fatal(err)
	}
	c = res.Contents[0]
	meta = reeveMeta(t, res)
	if !bytes.Equal(c.Blob, big[mcpface.InlineMax:]) || meta["offset"] != float64(mcpface.InlineMax) || meta["sha256"] != digestOfBytes(big) {
		t.Fatalf("page 1 %s %v", short(c), meta)
	}
	if _, has := meta["nextOffset"]; has {
		t.Fatalf("the last page names a next one: %v", meta)
	}
	if _, has := meta["url"]; has {
		t.Fatalf("a page at an offset carries a url: %v", meta)
	}

	// The backend's refusals: a sensitive name, an unknown job, and a
	// climb (which the face refuses before the backend).
	_, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://job/j-1/artifact/out/.env"})
	if d := faceError(t, err, wire.CodePolicyDenied); d.Rule != "transfer.sensitive" {
		t.Fatalf("sensitive: %+v", d)
	}
	_, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://job/j-404/artifact/out/a.txt"})
	if d := faceError(t, err, wire.CodeInvalidParams); d.Reason != "jobId" {
		t.Fatalf("unknown job: %+v", d)
	}
	_, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://job/j-1/artifact/../x"})
	faceError(t, err, wire.CodeInvalidParams)

	// Without the transfer surface the face answers the gate's refusal.
	execOnly := newXferSrv(t, surfaceResolver{subject: "pair:ed19:aaaa", surfaces: []string{policy.SurfaceExec}}, nil)
	cs = mcpClient(t, execOnly.h)
	_, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: mcpface.ResourceJobsURI})
	if d := faceError(t, err, wire.CodePolicyDenied); d.Rule != "surface.transfer" {
		t.Fatalf("exec-only: %+v", d)
	}
	// A daemon without a job store lists the resource but cannot serve it:
	// method_not_found (the SDK's client keeps the code, not the data).
	x.s.opt.Jobs = nil
	cs = mcpClient(t, x.ctl)
	_, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: mcpface.ResourceJobsURI})
	var rpcErr *jsonrpc.Error
	if !errors.As(err, &rpcErr) || rpcErr.Code != int64(wire.CodeMethodNotFound) {
		t.Fatalf("no job store: %T %v", err, err)
	}
	_, err = cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "reeve://job/j-1/artifact/out/a.txt"})
	if !errors.As(err, &rpcErr) || rpcErr.Code != int64(wire.CodeMethodNotFound) {
		t.Fatalf("no job store, a page: %T %v", err, err)
	}
}

// An artifact the store would not take for a pull, over
// transfer.maxFileBytes, is still read in pages; its first page carries
// no download URL, since there is no transfer to sign.
func TestAnArtifactOverMaxFileBytesReadsInPagesWithoutAURL(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, func(c *config.Config) {
		c.Policy.Transfer.MaxFileBytes = config.ByteSize(mcpface.InlineMax)
	})
	body := bytes.Repeat([]byte{'x'}, mcpface.InlineMax+5)
	writeArtifact(t, x.home, "j-1/out/big.log", string(body), 0o644)
	putJob(t, x, "j-1", identity.Owner.Subject, time.Now())
	p0, e := readRPC(t, x.ctl, "j-1", "out/big.log", 0)
	if e != nil {
		t.Fatalf("page 0: %+v", e)
	}
	wantPage(t, p0, mcpface.ArtifactPage{Size: int64(len(body)), Offset: 0, NextOffset: mcpface.InlineMax, SHA256: digestOfBytes(body), MIMEType: wantMIME(".log", "text/plain"), Text: string(body[:mcpface.InlineMax])})
	if p0.URL != "" {
		t.Fatalf("a file the store would not take has a URL: %q", p0.URL)
	}
	if entries, _ := os.ReadDir(transfer.Dir(x.home)); len(entries) != 0 {
		t.Fatalf("no transfer was opened: %v", entries)
	}
}

// An exec job's own artifacts are what its listing and a pull by job
// serve: runJob writes stdout and stderr under the data root's
// artifacts/JOB, and the resources and the pull read that directory, not
// one a test made up elsewhere.
func TestResourcesServeAnExecJobsOwnArtifacts(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	const stdoutText, stderrText = "go version go1.26 darwin/arm64\n", "warn\n"
	x.s.opt.Runner = func(_ context.Context, _ wire.ExecPlan, o exec.Options) (exec.Result, error) {
		_, _ = o.Stdout.Write([]byte(stdoutText))
		_, _ = o.Stderr.Write([]byte(stderrText))
		return exec.Result{ExitCode: 0}, nil
	}
	if err := os.MkdirAll(homePath(t, "jobs/t-1"), 0o755); err != nil {
		t.Fatal(err)
	}
	prepared, e := ownerRPC(t, x, "reeve.exec.prepare", map[string]any{"cmd": "go version", "cwd": "home://jobs/t-1"})
	if e != nil {
		t.Fatal(e)
	}
	run, e := ownerRPC(t, x, "reeve.exec.run", map[string]any{"planId": prepared["planId"]})
	if e != nil {
		t.Fatal(e)
	}
	jobID := run["jobId"].(string)
	deadline := time.Now().Add(15 * time.Second)
	for {
		job, e := ownerRPC(t, x, "reeve.jobs.get", map[string]any{"jobId": jobID})
		if e != nil {
			t.Fatal(e)
		}
		if job["state"] != wire.JobWorking && job["state"] != wire.JobSubmitted {
			if job["state"] != wire.JobCompleted {
				t.Fatalf("the job ended %v", job["state"])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the job is still %v", job["state"])
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Nothing the test wrote: the files are where runJob put them.
	if entries, err := os.ReadDir(filepath.Join(x.home, "artifacts", jobID)); err != nil || len(entries) != 2 {
		t.Fatalf("artifacts/JOB: %v %v", entries, err)
	}
	got, e := listRPC(t, x.ctl, jobID)
	if e != nil || len(got.Jobs) != 1 || len(got.Jobs[0].Artifacts) != 2 {
		t.Fatalf("list: %+v %v", got, e)
	}
	sizes := map[string]int64{}
	for _, a := range got.Jobs[0].Artifacts {
		sizes[a.Name] = a.Size
	}
	if sizes["stdout"] != int64(len(stdoutText)) || sizes["stderr"] != int64(len(stderrText)) {
		t.Fatalf("sizes %v", sizes)
	}
	// The page reads the real bytes.
	page, e := readRPC(t, x.ctl, jobID, "stdout", 0)
	if e != nil || page.Text != stdoutText {
		t.Fatalf("read stdout: size %d text %s %v", page.Size, brief(page.Text), e)
	}
	// A pull by job serves the same files, with a URL that answers them.
	out, e := ownerRPC(t, x, "reeve.transfer.pull", map[string]any{"jobId": jobID, "glob": "stderr"})
	if e != nil {
		t.Fatal(e)
	}
	files := out["manifest"].(map[string]any)["files"].([]any)
	if len(files) != 1 || files[0].(map[string]any)["path"] != "stderr" {
		t.Fatalf("pull by job: %v", files)
	}
	urls := out["urls"].([]any)
	if len(urls) != 1 || urls[0].(map[string]any)["path"] != "stderr" {
		t.Fatalf("urls: %v", urls)
	}
	srv := httptest.NewServer(x.h)
	defer srv.Close()
	resp, err := http.Get(srv.URL + urls[0].(map[string]any)["url"].(string)) //nolint:gosec // a test server
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != stderrText {
		t.Fatalf("GET: %d %q", resp.StatusCode, body)
	}
}

// A link under the roots aliasing a secret is refused as the secret is:
// the name asked for and the file it is are both against the deny list,
// the policy allowing the secret's directory changes nothing, the page is
// never read, and the refusal is audited.
func TestResourcesFileRefusesASecretThroughALink(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	x.s.opt.Policy = fileRules(t, x, "home://logs/*", "home://secrets/*")
	writeHome(t, "secrets/.env", "TOKEN=secret\n", 0o600)
	writeHome(t, "logs/a.log", "alpha\n", 0o644)
	if err := os.Symlink(homePath(t, "secrets/.env"), homePath(t, "logs/alias.txt")); err != nil {
		t.Fatal(err)
	}
	page, e := fileRPC(t, x.ctl, "home://logs/alias.txt", 0)
	if e == nil || e.Code != wire.CodePolicyDenied || e.Data.Rule != "transfer.sensitive" || !strings.Contains(e.Message, "home://logs/alias.txt") {
		t.Fatalf("a link to a secret: %+v", e)
	}
	if page.Text != "" || page.Blob != nil {
		t.Fatalf("the secret was read: %q", page.Text)
	}
	if row := lastAuditRow(t, x); row.Kind != "transfer" || row.Op != "pull" || row.Outcome != "refused" {
		t.Fatalf("audit %+v", row)
	}
	// A job's artifact through a link, the same way.
	putJob(t, x, "j-1", identity.Owner.Subject, time.Now())
	writeArtifact(t, x.home, "j-1/.env", "TOKEN=secret\n", 0o600)
	writeArtifact(t, x.home, "j-1/out/real.txt", "r\n", 0o644)
	if err := os.Symlink(filepath.Join(x.home, "artifacts", "j-1", ".env"), filepath.Join(x.home, "artifacts", "j-1", "out", "alias.txt")); err != nil {
		t.Fatal(err)
	}
	if p, e := readRPC(t, x.ctl, "j-1", "out/alias.txt", 0); e == nil || e.Data.Rule != "transfer.sensitive" || p.Text != "" {
		t.Fatalf("an artifact through a link: %+v %v", p, e)
	}
}

// An empty file's page carries the digest of no bytes, as every page
// carries the digest of what it holds.
func TestResourcesFileOfAnEmptyFileCarriesTheEmptyDigest(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	x.s.opt.Policy = fileRules(t, x, "home://logs/*")
	writeHome(t, "logs/empty.log", "", 0o644)
	page, e := fileRPC(t, x.ctl, "home://logs/empty.log", 0)
	if e != nil {
		t.Fatal(e)
	}
	if page.Size != 0 || page.Text != "" || page.Blob != nil || page.PageSHA256 != "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("page %+v", page)
	}
}

// A page the read was allowed answers with no URL when the store refuses
// the download (here over transfer.maxBytes): the page is not lost with
// the URL, and the refusal is audited; the next pull says why.
func TestResourcesFileAnswersThePageWhenTheStoreRefusesTheDownload(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, func(c *config.Config) {
		c.Policy.Transfer.MaxBytes = mcpface.InlineMax + 1
	})
	x.s.opt.Policy = fileRules(t, x, "home://logs/*")
	body := strings.Repeat("y", 2*mcpface.InlineMax)
	writeHome(t, "logs/big.log", body, 0o644)
	page, e := fileRPC(t, x.ctl, "home://logs/big.log", 0)
	if e != nil {
		t.Fatalf("the page: %v", e)
	}
	if page.URL != "" || page.Text != body[:mcpface.InlineMax] || page.Size != int64(len(body)) || page.NextOffset != mcpface.InlineMax {
		t.Fatalf("page url %q size %d next %d text %d", page.URL, page.Size, page.NextOffset, len(page.Text))
	}
	if row := lastAuditRow(t, x); row.Kind != "transfer" || row.Op != "pull" || row.Outcome != "refused" || row.Rule != "transfer.maxBytes" {
		t.Fatalf("audit %+v", row)
	}
	if entries, _ := os.ReadDir(transfer.Dir(x.home)); len(entries) != 0 {
		t.Fatalf("a refused download stored %v", entries)
	}
}

// A caller that asks no URL for an artifact (the stdio proxy, which would
// only drop it) gets none, and a running job's large artifact is not
// snapshotted for it: nothing is copied on the node for a page read inline.
func TestResourcesReadWithoutTheURLOpensNoPull(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	big := bytes.Repeat([]byte{'y'}, 2*mcpface.InlineMax)
	writeArtifact(t, x.home, "j-run/out/big.log", string(big), 0o644)
	putJobState(t, x, "j-run", identity.Owner.Subject, wire.JobWorking, time.Now())
	_, resp := rpc(t, x.ctl, "", "reeve.resources.read", map[string]any{"jobId": "j-run", "name": "out/big.log", "offset": 0, "url": false}, nil)
	if resp.Error != nil {
		t.Fatal(resp.Error)
	}
	var page mcpface.ArtifactPage
	if err := resultInto(t, resp, &page); err != nil {
		t.Fatal(err)
	}
	if page.URL != "" || page.Text != string(big[:mcpface.InlineMax]) || page.NextOffset != mcpface.InlineMax {
		t.Fatalf("page url %q next %d text %d", page.URL, page.NextOffset, len(page.Text))
	}
	if entries, _ := os.ReadDir(transfer.Dir(x.home)); len(entries) != 0 {
		t.Fatalf("a page without a URL stored %v", entries)
	}
}
