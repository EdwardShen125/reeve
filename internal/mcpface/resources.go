package mcpface

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// Resources are a job's artifacts, and one file on a node by its path,
// read without a local proxy (PROTOCOL section 8.4). MCP 2026-07-28 has
// no resource containers, and a resources/read answer carries text or
// blob contents only, so the two are spelled as what it has: one
// resource, reeve://jobs, that reads as the caller's jobs which left
// artifacts and the artifacts each one left; one template,
// reeve://job/{jobId}/artifact/{+name}, that reads an artifact one page
// at a time; and the file templates, reeve://home{+path} and
// reeve://file{+path} on a daemon and reeve://node/{target}/... on a
// proxy, that read one file on a node one page at a time, a page being
// at most InlineMax bytes. The paging facts ride the answer's
// _meta.reeve: size, offset, the nextOffset while a page remains, and
// url when the backend has a signed download for a client that can
// fetch over HTTP; an artifact's page also carries the sha256 of the
// whole artifact, a file's the sha256 of the page alone, since a file
// on disk has none to claim.

const (
	// ResourceJobsURI is the resource that reads as the caller's jobs
	// with artifacts.
	ResourceJobsURI = "reeve://jobs"
	// ResourceArtifactTemplate reads one artifact of a job: name is the
	// artifact's path under the job directory, slashes included.
	ResourceArtifactTemplate = "reeve://job/{jobId}/artifact/{+name}"
	// ResourceHomeTemplate reads one file under the daemon's home: path is
	// the file's path under it, leading slash included (reeve://home/logs/a.log
	// is home://logs/a.log). ResourceFileTemplate reads one file by its
	// absolute path (reeve://file/var/log/a.log is /var/log/a.log). The
	// node-scoped forms name the node first, for a proxy that reaches many.
	ResourceHomeTemplate     = "reeve://home{+path}"
	ResourceFileTemplate     = "reeve://file{+path}"
	ResourceNodeHomeTemplate = "reeve://node/{target}/home{+path}"
	ResourceNodeFileTemplate = "reeve://node/{target}/file{+path}"
	// InlineMax is the most one resources/read answer carries inline.
	InlineMax = 1 << 20
	// resourceJSON is what reeve://jobs and the job list read as.
	resourceJSON = "application/json"
)

// Artifact is one file a job left behind, under its job directory.
type Artifact struct {
	// Name is the file's path under the job directory, slashes separated.
	Name string `json:"name"`
	// URI is the resource the artifact is read by; the face fills it.
	URI      string `json:"uri,omitempty"`
	Size     int64  `json:"size"`
	MIMEType string `json:"mimeType,omitempty"`
}

// JobArtifacts is a job and the artifacts it left, none included.
type JobArtifacts struct {
	JobID     string     `json:"jobId"`
	State     string     `json:"state"`
	Artifacts []Artifact `json:"artifacts"`
}

// ArtifactPage is one page of an artifact: Text when its bytes are text,
// Blob otherwise, never both and never more than InlineMax of either. An
// empty artifact's page carries neither.
type ArtifactPage struct {
	Size       int64  `json:"size"`
	Offset     int64  `json:"offset"`
	NextOffset int64  `json:"nextOffset,omitempty"`
	SHA256     string `json:"sha256"`
	MIMEType   string `json:"mimeType,omitempty"`
	Text       string `json:"text,omitempty"`
	Blob       []byte `json:"blob,omitempty"`
	// URL is a signed download of the whole artifact, when the backend
	// has one and the client could use it.
	URL string `json:"url,omitempty"`
}

// ResourcesBackend is the optional half of a Backend that serves a job's
// artifacts as resources (PROTOCOL section 8.4). A face over a Backend
// without it lists no artifact resource.
type ResourcesBackend interface {
	// Artifacts answers the jobs which left artifacts, the most recent
	// first, or only jobID's when it names one. A job without artifacts
	// may be left out or listed with none.
	Artifacts(ctx context.Context, p wire.Principal, jobID string) ([]JobArtifacts, error)
	// ArtifactPage answers the page of a job's artifact that starts at
	// offset: at most InlineMax bytes, and the facts of the whole file.
	ArtifactPage(ctx context.Context, p wire.Principal, jobID, name string, offset int64) (ArtifactPage, error)
}

// FilePage is one page of a file on a node: Text when its bytes are text,
// Blob otherwise, never both and never more than InlineMax; Size as the
// file was when read; PageSHA256 of the bytes carried; URL a signed
// download of the whole file when the backend has one.
type FilePage struct {
	Size       int64  `json:"size"`
	Offset     int64  `json:"offset"`
	NextOffset int64  `json:"nextOffset,omitempty"`
	PageSHA256 string `json:"pageSha256,omitempty"`
	MIMEType   string `json:"mimeType,omitempty"`
	Text       string `json:"text,omitempty"`
	Blob       []byte `json:"blob,omitempty"`
	URL        string `json:"url,omitempty"`
}

// FilesBackend is the optional half of a Backend that serves one file on
// a node as a resource, read a page at a time under the pull's policy
// (PROTOCOL section 8.4). Templates says which of the four file templates
// the backend serves: the two local ones on a daemon, the two node-scoped
// ones on a proxy. A face over a Backend without the half lists none.
type FilesBackend interface {
	// FileTemplates is the URITemplates the backend serves, in the order
	// they are listed.
	FileTemplates() []string
	// FilePage answers the page of the file at path, spelled as a pull's
	// paths entry (home://..., ~/... or an absolute path; a relative one is
	// under the home), that starts at offset: at most InlineMax bytes,
	// read from the file as it is. target names the node on a proxy and is
	// empty on a daemon.
	FilePage(ctx context.Context, p wire.Principal, target, path string, offset int64) (FilePage, error)
}

var jobIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// fileResourceDescription is what every file template says of itself.
const fileResourceDescription = "One file on the node by its path, a page of at most 1 MiB: text when the bytes are text, blob otherwise, read under the pull's policy (PROTOCOL 8.4). _meta.reeve carries size, offset, nextOffset and pageSha256 of the bytes carried, and on a daemon url, a signed download for the whole file while it is under transfer.maxFileBytes (a proxy answers none); page with _meta.reeve.offset in the request. The file is read as it is: a file being written moves under the paging, and pull is the way to fetch a whole file verified against its manifest."

// fileTemplates are the four file templates the face knows, by the name
// and title each is listed under. A backend naming anything else is
// skipped.
var fileTemplates = map[string][2]string{
	ResourceHomeTemplate:     {"home_file", "A file under the node's home"},
	ResourceFileTemplate:     {"file", "A file on the node by its absolute path"},
	ResourceNodeHomeTemplate: {"node_home_file", "A file under a node's home"},
	ResourceNodeFileTemplate: {"node_file", "A file on a node by its absolute path"},
}

// addResources registers the resources when the backend has the halves:
// the jobs resource and the artifact template with the resources half,
// and the file templates the files half names, each known one.
func (f *face) addResources(s *mcp.Server) {
	if _, ok := f.backend.(ResourcesBackend); ok {
		s.AddResource(&mcp.Resource{
			URI: ResourceJobsURI, Name: "jobs", Title: "Jobs with artifacts",
			Description: "The caller's jobs that left artifacts, the most recent first, each artifact with the uri it is read by (PROTOCOL 8.4).",
			MIMEType:    resourceJSON,
		}, f.jobsResource)
		s.AddResourceTemplate(&mcp.ResourceTemplate{
			URITemplate: ResourceArtifactTemplate, Name: "artifact", Title: "A job's artifact",
			Description: "One artifact of a job (PROTOCOL 8.4), a page of at most 1 MiB: text when the bytes are text, blob otherwise. _meta.reeve carries size, offset and nextOffset; page with _meta.reeve.offset in the request.",
			MIMEType:    "application/octet-stream",
		}, f.artifactResource)
	}
	if files, ok := f.backend.(FilesBackend); ok {
		for _, tmpl := range files.FileTemplates() {
			names, known := fileTemplates[tmpl]
			if !known {
				continue
			}
			s.AddResourceTemplate(&mcp.ResourceTemplate{
				URITemplate: tmpl, Name: names[0], Title: names[1],
				Description: fileResourceDescription,
				MIMEType:    "application/octet-stream",
			}, f.fileResource)
		}
	}
}

// artifactURI is the resource an artifact is read by: each segment of its
// name escaped, the slashes kept, so {+name} matches it whole.
func artifactURI(jobID, name string) string {
	parts := strings.Split(name, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return "reeve://job/" + jobID + "/artifact/" + strings.Join(parts, "/")
}

// parseArtifactURI is the job id and the artifact name a read asks for.
// The name may hold slashes and escaped characters and is a clean relative
// path or nothing: no climb, no backslash, no NUL, no empty segment.
func parseArtifactURI(uri string) (jobID, name string, err error) {
	rest, ok := strings.CutPrefix(uri, "reeve://job/")
	if !ok {
		return "", "", wire.Errf(wire.CodeInvalidParams, "uri", "%q is not an artifact resource", uri)
	}
	jobID, raw, ok := strings.Cut(rest, "/artifact/")
	if !ok || !jobIDRE.MatchString(jobID) {
		return "", "", wire.Errf(wire.CodeInvalidParams, "jobId", "%q names no job", uri)
	}
	if name, err = url.PathUnescape(raw); err != nil {
		return "", "", wire.Errf(wire.CodeInvalidParams, "name", "%q is not a path: %v", raw, err)
	}
	if !validArtifactName(name) {
		return "", "", wire.Errf(wire.CodeInvalidParams, "name", "%q is not a clean relative path", name)
	}
	return jobID, name, nil
}

// validArtifactName reports whether name is a clean relative slash path:
// no empty, "." or ".." segment, no backslash, no NUL.
func validArtifactName(name string) bool {
	if name == "" || strings.ContainsAny(name, "\x00\\") {
		return false
	}
	return path.Clean("/"+name) == "/"+name
}

// parseFileURI is the node and the path a file resource read asks for.
// The path is {+path} unescaped, and names one file: a leading slash
// included (else the template matched a longer word, as reeve://homex
// matches reeve://home{+path}), no NUL, no backslash, no ".." segment and
// no glob character, which pull expands, not this. A node form carries a
// target first, by jobIDRE's rule. The path reaches the backend the way
// a pull's paths entry is spelled: home:// under the home, or the
// absolute path itself; a relative spelling never does.
func parseFileURI(uri string) (target, path string, err error) {
	rest, node := "", false
	switch {
	case strings.HasPrefix(uri, "reeve://home"), strings.HasPrefix(uri, "reeve://file"):
		rest = uri[len("reeve://"):]
	case strings.HasPrefix(uri, "reeve://node/"):
		rest, node = uri[len("reeve://node/"):], true
	default:
		return "", "", wire.Errf(wire.CodeInvalidParams, "uri", "%q is not a file resource", uri)
	}
	if node {
		target, rest, _ = strings.Cut(rest, "/")
		if !jobIDRE.MatchString(target) {
			return "", "", wire.Errf(wire.CodeInvalidParams, "target", "target %q is not a node name or id", target)
		}
	}
	if len(rest) < len("home") || (rest[:4] != "home" && rest[:4] != "file") {
		return "", "", wire.Errf(wire.CodeInvalidParams, "uri", "%q is not a file resource", uri)
	}
	kind, raw := rest[:4], rest[4:]
	if path, err = url.PathUnescape(raw); err != nil {
		return "", "", wire.Errf(wire.CodeInvalidParams, "path", "%q is not a path: %v", raw, err)
	}
	// A relative spelling never reaches the backend: the leading slash is
	// what makes home a word of its own and the path a path.
	if !strings.HasPrefix(path, "/") {
		return "", "", wire.Errf(wire.CodeInvalidParams, "path", "%q names no file", path)
	}
	if strings.ContainsAny(path, "\x00\\") || slices.Contains(strings.Split(path, "/"), "..") {
		return "", "", wire.Errf(wire.CodeInvalidParams, "path", "%q is not a clean path: no NUL, no backslash, no .. segment", path)
	}
	if strings.ContainsAny(path, "*?[") {
		return "", "", wire.Errf(wire.CodeInvalidParams, "path", "a file resource names one file; pull expands a glob: %q", path)
	}
	if kind == "home" {
		path = "home://" + strings.TrimPrefix(path, "/")
	}
	return target, path, nil
}

// requestOffset is _meta.reeve.offset: absent or null is the first page; a
// whole number of bytes up to 2^53, however the client spelled it. The
// rest of _meta is the protocol's own and is not looked at.
func requestOffset(meta mcp.Meta) (int64, error) {
	raw, has := meta["reeve"]
	if !has || raw == nil {
		return 0, nil
	}
	reeve, ok := raw.(map[string]any)
	if !ok {
		return 0, wire.Errf(wire.CodeInvalidParams, "_meta", "_meta.reeve is not an object")
	}
	raw, has = reeve["offset"]
	if !has || raw == nil {
		return 0, nil
	}
	var n int64
	switch v := raw.(type) {
	case float64:
		if v != math.Trunc(v) {
			return 0, offsetError(raw)
		}
		n = int64(v)
	case json.Number:
		var err error
		if n, err = v.Int64(); err != nil {
			return 0, offsetError(raw)
		}
	case int:
		n = int64(v)
	case int64:
		n = v
	default:
		return 0, offsetError(raw)
	}
	if n < 0 || n > 1<<53 {
		return 0, offsetError(raw)
	}
	return n, nil
}

func offsetError(v any) error {
	return wire.Errf(wire.CodeInvalidParams, "offset", "_meta.reeve.offset %v is not a whole number of bytes in [0, 2^53]", v)
}

// jobsResource is reeve://jobs: the caller's jobs with artifacts, as JSON.
func (f *face) jobsResource(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
	p, err := caller(ctx)
	if err != nil {
		return nil, rpcError(err)
	}
	jobs, err := f.backend.(ResourcesBackend).Artifacts(ctx, p, "")
	if err != nil {
		return nil, rpcError(err)
	}
	if jobs == nil {
		jobs = []JobArtifacts{}
	}
	for i := range jobs {
		if jobs[i].Artifacts == nil {
			jobs[i].Artifacts = []Artifact{}
		}
		for j := range jobs[i].Artifacts {
			jobs[i].Artifacts[j].URI = artifactURI(jobs[i].JobID, jobs[i].Artifacts[j].Name)
		}
	}
	b, err := json.MarshalIndent(map[string][]JobArtifacts{"jobs": jobs}, "", "  ")
	if err != nil {
		return nil, rpcError(err)
	}
	return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: req.Params.URI, MIMEType: resourceJSON, Text: string(b)}}}, nil
}

// artifactResource is one page of an artifact.
func (f *face) artifactResource(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
	jobID, name, err := parseArtifactURI(req.Params.URI)
	if err != nil {
		return nil, rpcError(err)
	}
	offset, err := requestOffset(req.Params.Meta)
	if err != nil {
		return nil, rpcError(err)
	}
	p, err := caller(ctx)
	if err != nil {
		return nil, rpcError(err)
	}
	page, err := f.backend.(ResourcesBackend).ArtifactPage(ctx, p, jobID, name, offset)
	if err != nil {
		return nil, rpcError(err)
	}
	c := &mcp.ResourceContents{URI: req.Params.URI, MIMEType: page.MIMEType}
	if page.Text != "" {
		c.Text = page.Text
	} else {
		c.Blob = page.Blob
	}
	reeve := map[string]any{"size": page.Size, "offset": page.Offset, "sha256": page.SHA256}
	// nextOffset is omitempty in the page: zero is "no page remains",
	// which the last page of a file starting at 0 can never be.
	if page.NextOffset > 0 {
		reeve["nextOffset"] = page.NextOffset
	}
	if page.URL != "" {
		reeve["url"] = page.URL
	}
	return &mcp.ReadResourceResult{
		Contents: []*mcp.ResourceContents{c},
		Meta:     mcp.Meta{"reeve": reeve},
	}, nil
}

// fileResource is one page of a file on a node: artifactResource's twin,
// with the page's own sha256 and no whole-file one, since a file on disk
// has none to claim.
func (f *face) fileResource(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
	target, path, err := parseFileURI(req.Params.URI)
	if err != nil {
		return nil, rpcError(err)
	}
	offset, err := requestOffset(req.Params.Meta)
	if err != nil {
		return nil, rpcError(err)
	}
	files, ok := f.backend.(FilesBackend)
	if !ok {
		return nil, rpcError(wire.NewError(wire.CodeInternalError, "internal_error", "the backend serves no file resource"))
	}
	p, err := caller(ctx)
	if err != nil {
		return nil, rpcError(err)
	}
	page, err := files.FilePage(ctx, p, target, path, offset)
	if err != nil {
		return nil, rpcError(err)
	}
	c := &mcp.ResourceContents{URI: req.Params.URI, MIMEType: page.MIMEType}
	if page.Text != "" {
		c.Text = page.Text
	} else {
		c.Blob = page.Blob
	}
	reeve := map[string]any{"size": page.Size, "offset": page.Offset}
	// nextOffset and pageSha256 are omitempty in the page: absent is
	// "no page remains" and "no bytes carried".
	if page.NextOffset > 0 {
		reeve["nextOffset"] = page.NextOffset
	}
	if page.PageSHA256 != "" {
		reeve["pageSha256"] = page.PageSHA256
	}
	if page.URL != "" {
		reeve["url"] = page.URL
	}
	return &mcp.ReadResourceResult{
		Contents: []*mcp.ResourceContents{c},
		Meta:     mcp.Meta{"reeve": reeve},
	}, nil
}

// rpcError carries a refusal as a JSON-RPC error with reeve's code and
// data, since a resources/read answer has no isError to put it in.
func rpcError(err error) error {
	e := &wire.Error{}
	if !errors.As(err, &e) {
		e = wire.NewError(wire.CodeInternalError, "internal_error", "the call failed inside the daemon")
	}
	data, _ := json.Marshal(e.Data) // an ErrorData always marshals
	return &jsonrpc.Error{Code: int64(e.Code), Message: e.Message, Data: data}
}
