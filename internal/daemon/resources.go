package daemon

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/transfer"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// A job's artifacts, and one file by its path, as MCP resources (PROTOCOL
// section 8.4): the artifacts are the files under home://jobs/JOB/,
// which is what reeve.transfer.pull by jobId serves; the file is any one
// on the node a pull's paths entry names. Both are read in place a page
// at a time. The RPCs are gated like a pull (the transfer surface in
// handleTransferMethod, then the policy over a pull plan of the paths) so
// the proxy can serve the same resources without a local disk; the
// daemon's own face reaches them through mcpBackend.

const (
	// resourcesMaxJobs is how many jobs a list without a job id names.
	resourcesMaxJobs = 50
	// resourcesMaxArtifacts is how many artifacts one job lists.
	resourcesMaxArtifacts = 200
)

// resourcesListResult is what reeve.resources.list answers.
type resourcesListResult struct {
	Jobs []mcpface.JobArtifacts `json:"jobs"`
}

// resourcesReady reports whether this daemon serves artifacts: they are
// the files of a job store's jobs, read under a data root like a transfer.
func (s *Server) resourcesReady() *wire.Error {
	if s.opt.Home == "" || s.opt.Jobs == nil {
		return wire.Errf(wire.CodeMethodNotFound, "method_not_found", "this daemon runs no jobs")
	}
	return nil
}

// resourcesList is reeve.resources.list: with a job id, that job and its
// artifacts, none included; without one, the caller's jobs that left
// artifacts, the most recent first, at most resourcesMaxJobs of them. The
// owner sees every job; a paired principal only the ones it submitted,
// since the names of another principal's artifacts are not its business.
// The policy sees a pull of the listed paths, and its denial is the one
// transferPull answers.
func (s *Server) resourcesList(principal wire.Principal, jobID string) (resourcesListResult, *wire.Error) {
	if e := s.resourcesReady(); e != nil {
		return resourcesListResult{}, e
	}
	if jobID != "" {
		j, e := s.resourceJob(jobID)
		if e != nil {
			return resourcesListResult{}, e
		}
		arts, e := s.jobArtifacts(principal, jobID)
		if e != nil {
			return resourcesListResult{}, e
		}
		return resourcesListResult{Jobs: []mcpface.JobArtifacts{{JobID: jobID, State: j.State, Artifacts: arts}}}, nil
	}
	all, err := s.opt.Jobs.Jobs("")
	if err != nil {
		return resourcesListResult{}, s.internal(err)
	}
	out := []mcpface.JobArtifacts{}
	for _, j := range all {
		if len(out) == resourcesMaxJobs {
			break
		}
		if !principal.Owner && j.Principal != principal.Subject {
			continue
		}
		arts, e := s.jobArtifacts(principal, j.JobID)
		if e != nil {
			return resourcesListResult{}, e
		}
		if len(arts) == 0 {
			continue
		}
		out = append(out, mcpface.JobArtifacts{JobID: j.JobID, State: j.State, Artifacts: arts})
	}
	return resourcesListResult{Jobs: out}, nil
}

// resourceJob is the job a job id must name: a well-formed id, and one
// the store knows.
func (s *Server) resourceJob(jobID string) (wire.Job, *wire.Error) {
	if !validJobID(jobID) {
		return wire.Job{}, wire.Errf(wire.CodeInvalidParams, "jobId", "jobId %q is not a job id", jobID)
	}
	j, ok, err := s.opt.Jobs.Job(jobID)
	if err != nil {
		return wire.Job{}, s.internal(err)
	}
	if !ok {
		return wire.Job{}, wire.Errf(wire.CodeInvalidParams, "jobId", "job %q: %v", jobID, jobs.ErrNotFound)
	}
	return j, nil
}

// jobArtifacts is one job's artifact list: the regular files under its
// directory, in Walk's order, a secret-looking name left out as a pull
// by job leaves it, at most resourcesMaxArtifacts. Each one is resolved
// under the job's artifact directory as a pull resolves it, and the policy must allow
// a pull of them all; a denial is the pull's, audited as one.
func (s *Server) jobArtifacts(principal wire.Principal, jobID string) ([]mcpface.Artifact, *wire.Error) {
	root, err := s.jobRoot(jobID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []mcpface.Artifact{}, nil
		}
		return nil, wire.Errf(wire.CodeInvalidParams, "jobId", "job %q has no artifact directory: %v", jobID, err)
	}
	all, err := transfer.Walk(root, nil)
	if err != nil {
		return nil, wire.Errf(wire.CodeInvalidParams, "jobId", "job %q has no artifact directory: %v", jobID, err)
	}
	arts, policyPaths := []mcpface.Artifact{}, []string{}
	for _, p := range all {
		if s.transfers().SensitivePath(p) != "" {
			continue
		}
		// A link out of the job's directory, or a file that went away, is
		// left out as a secret is: it is no artifact to list, and reading
		// it by name is refused as a pull refuses it.
		real, _, e := resolveUnder(root, p)
		if e != nil {
			continue
		}
		info, err := os.Stat(real)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		spelled, err := policyCwd(real)
		if err != nil {
			return nil, s.internal(err)
		}
		arts, policyPaths = append(arts, mcpface.Artifact{Name: p, Size: info.Size(), MIMEType: mimeByExtension(p)}), append(policyPaths, spelled)
		if len(arts) == resourcesMaxArtifacts {
			break
		}
	}
	if e := s.allowPull(principal, policyPaths); e != nil {
		return nil, e
	}
	return arts, nil
}

// artifactDir is the job's artifact directory under the data root, where
// exec writes a job's stdout and stderr and a delegate its patch and
// outputs (PROTOCOL 8.5), and what the job's artifact list names.
func (s *Server) artifactDir(jobID string) string {
	return filepath.Join(s.opt.Home, "artifacts", jobID)
}

// jobRoot is artifactDir resolved the way a cwd is: through the symlinks
// on the way. A job that wrote nothing has no directory, and that is an
// error wrapping os.ErrNotExist.
func (s *Server) jobRoot(jobID string) (string, error) {
	return exec.ResolveDir(s.artifactDir(jobID))
}

// allowPull evaluates a pull of the paths for the principal: nil when
// allowed, the denial as transferPull answers it otherwise.
func (s *Server) allowPull(principal wire.Principal, policyPaths []string) *wire.Error {
	if len(policyPaths) == 0 {
		return nil
	}
	plan := wire.Plan{Op: wire.OpTransferPull, Transfer: &wire.TransferPlan{Direction: wire.OpTransferPull, Paths: policyPaths}}
	if d := s.opt.Policy.Evaluate(principal, plan); !d.Allowed {
		s.auditTransfer(principal, "pull", "refused", d.Detail, d.Rule)
		return toWireError(d.Err(""))
	}
	return nil
}

// resourcesRead is reeve.resources.read: one page of a job's artifact,
// at most mcpface.InlineMax bytes from offset, with the facts of the
// whole file. The name is a clean relative path or nothing; it resolves
// under the job's root as a pull path does, with the same refusals, and
// a sensitive name is refused as a pull refuses it, never read. The
// policy sees a pull of that one file. A file larger than a page starts
// with a signed download URL of the whole file, as a pull signs it (a
// running job's through a snapshot, an ended job's in place), unless
// the store would not take it (over transfer.maxFileBytes): that one is
// read in pages only.
// A caller that takes no URL (wantURL false) opens no pull: nothing is
// copied for a page it reads inline.
func (s *Server) resourcesRead(principal wire.Principal, jobID, name string, offset int64, wantURL bool) (mcpface.ArtifactPage, *wire.Error) {
	if e := s.resourcesReady(); e != nil {
		return mcpface.ArtifactPage{}, e
	}
	if _, e := s.resourceJob(jobID); e != nil {
		return mcpface.ArtifactPage{}, e
	}
	if !validArtifactName(name) {
		return mcpface.ArtifactPage{}, wire.Errf(wire.CodeInvalidParams, "name", "name %q is not a clean relative path", name)
	}
	root, err := s.jobRoot(jobID)
	if err != nil {
		return mcpface.ArtifactPage{}, wire.Errf(wire.CodeInvalidParams, "jobId", "job %q has no artifact directory: %v", jobID, err)
	}
	real, rel, e := resolveUnder(root, name)
	if e != nil {
		s.auditTransfer(principal, "pull", "refused", e.Message, e.Data.Rule)
		return mcpface.ArtifactPage{}, e
	}
	// The name asked for and the file it is are both checked: a link under
	// the root aliasing a secret names no secret, and reads one.
	rule := s.transfers().SensitivePath(name)
	if rule == "" {
		rule = s.transfers().SensitivePath(filepath.ToSlash(rel))
	}
	if rule != "" {
		e := sensitiveRefusal(name, rule)
		s.auditTransfer(principal, "pull", "refused", e.Message, e.Data.Rule)
		return mcpface.ArtifactPage{}, e
	}
	info, err := os.Stat(real)
	if err != nil || !info.Mode().IsRegular() {
		return mcpface.ArtifactPage{}, wire.Errf(wire.CodeInvalidParams, "path", "%s is not a file", name)
	}
	spelled, err := policyCwd(real)
	if err != nil {
		return mcpface.ArtifactPage{}, s.internal(err)
	}
	if e := s.allowPull(principal, []string{spelled}); e != nil {
		return mcpface.ArtifactPage{}, e
	}
	size := info.Size()
	// An offset is inside the file, or 0 of an empty one, whose page is
	// empty; past the end there is no page.
	if offset < 0 || offset > size || (offset == size && size > 0) {
		return mcpface.ArtifactPage{}, wire.Errf(wire.CodeInvalidParams, "offset", "offset %d is not within %s (%d bytes)", offset, name, size)
	}
	page, err := readArtifactPage(real, size, offset, name)
	if err != nil {
		return mcpface.ArtifactPage{}, s.internal(err)
	}
	if wantURL && size > mcpface.InlineMax && offset == 0 && size <= int64(s.opt.Config.Policy.Transfer.MaxFileBytes) {
		url, e := s.signedArtifact(principal, jobID, root, filepath.ToSlash(rel))
		if e != nil {
			// The page was read and the read was allowed: the download
			// the store refused is signedArtifact's audit row, and the
			// next pull says why.
			url = ""
		}
		page.URL = url
	} else {
		s.auditTransfer(principal, "pull", "ok", fmt.Sprintf("%s %s: %d bytes read inline at %d", jobID, name, min(size-offset, mcpface.InlineMax), offset), "")
	}
	return page, nil
}

// validArtifactName is mcpface's rule for an artifact's name: a clean
// relative slash path, with no empty, "." or ".." segment, no backslash
// and no NUL.
func validArtifactName(name string) bool {
	if name == "" || strings.ContainsAny(name, "\x00\\") {
		return false
	}
	return path.Clean("/"+name) == "/"+name
}

// sensitiveRefusal is what the store answers for a sensitive path: the
// rule from its deny list, naming the path.
func sensitiveRefusal(p, rule string) *wire.Error {
	e := wire.Errf(wire.CodePolicyDenied, "policy_denied", "%s matches the sensitive deny list (%s); exclude it or allow it in policy.transfer.sensitiveExtra", p, rule)
	e.Data.Rule, e.Data.Detail = "transfer.sensitive", e.Message
	return e
}

// readArtifactPage reads the page of the file at real that starts at
// offset: the whole file streamed once through sha256, then at most
// InlineMax bytes from offset, as text when they are valid UTF-8 and as
// a blob otherwise, never both.
func readArtifactPage(real string, size, offset int64, name string) (mcpface.ArtifactPage, error) {
	// #nosec G304 -- real went through resolveUnder under the job's root and the policy's root rule.
	f, err := os.Open(real)
	if err != nil {
		return mcpface.ArtifactPage{}, err
	}
	defer f.Close() //nolint:errcheck // read-only
	sum := sha256.New()
	if _, err := io.Copy(sum, io.NewSectionReader(f, 0, size)); err != nil {
		return mcpface.ArtifactPage{}, err
	}
	n := min(size-offset, mcpface.InlineMax)
	page := mcpface.ArtifactPage{Size: size, Offset: offset, SHA256: "sha256:" + hex.EncodeToString(sum.Sum(nil))}
	if n > 0 {
		buf := make([]byte, n)
		if _, err := f.ReadAt(buf, offset); err != nil {
			return mcpface.ArtifactPage{}, err
		}
		if utf8.Valid(buf) {
			page.Text = string(buf)
		} else {
			page.Blob = buf
		}
	}
	page.MIMEType = mimeByExtension(name)
	if page.MIMEType == "" {
		if page.Blob != nil {
			page.MIMEType = "application/octet-stream"
		} else {
			page.MIMEType = "text/plain"
		}
	}
	if next := offset + n; next < size {
		page.NextOffset = next
	}
	return page, nil
}

// mimeByExtension is the file's MIME type by its extension, without the
// parameters; "" when the extension is unknown.
func mimeByExtension(name string) string {
	t := mime.TypeByExtension(strings.ToLower(filepath.Ext(name)))
	return strings.TrimSpace(strings.SplitN(t, ";", 2)[0])
}

// signedArtifact opens a pull of the one file, as transferPull does, and
// signs its download URL: the relative form the daemon already answers.
// The pull is the kind transferPull opens for the job: an ended job's
// artifacts are immutable and read in place; a running job's, and a file
// named by its path (jobID empty, which may still be written), are
// copied while hashed, so the download answers the manifest's bytes
// whatever the source does afterwards.
func (s *Server) signedArtifact(principal wire.Principal, jobID, root, rel string) (string, *wire.Error) {
	snapshot := true
	if jobID != "" {
		job, _, err := s.opt.Jobs.Job(jobID)
		if err != nil {
			return "", s.internal(err)
		}
		switch job.State {
		case wire.JobCompleted, wire.JobFailed, wire.JobCanceled, wire.JobRejected:
			snapshot = false
		}
	}
	var rec *transfer.Record
	var e *wire.Error
	if snapshot {
		rec, e = s.transfers().BeginPullSnapshot(principal.Subject, root, []string{rel})
	} else {
		rec, e = s.transfers().BeginPull(principal.Subject, root, []string{rel}, nil)
	}
	if e != nil {
		s.auditTransfer(principal, "pull", "refused", e.Message, e.Data.Rule)
		return "", e
	}
	s.auditTransfer(principal, "pull", "ok", fmt.Sprintf("%s %d files %d bytes, manifest %s", rec.TransferID, len(rec.Manifest.Files), rec.Manifest.TotalBytes, rec.Manifest.ManifestHash), "")
	f := rec.Manifest.Files[0]
	key := transfer.URLKey(s.opt.Key)
	exp := transfer.Expiry(s.opt.Now())
	sig := transfer.Sign(key, rec.TransferID, transfer.SubjectFile(f.Path), exp)
	return fmt.Sprintf("/v1/transfer/%s/file?path=%s&exp=%d&sig=%s", rec.TransferID, url.QueryEscape(f.Path), exp, sig), nil
}

// signedFile is signedArtifact for a file named by its path, which no
// job's state vouches for: always the snapshot, so the URL answers the
// bytes the page was read from whatever writes to the file afterwards.
func (s *Server) signedFile(principal wire.Principal, root, rel string) (string, *wire.Error) {
	return s.signedArtifact(principal, "", root, rel)
}

// resourcesFileRead is reeve.resources.file: one page of a file on this
// node by its path, read as it is under the pull's policy: the path
// resolves as a pull's paths entry does (home://, ~/ or absolute; a
// relative one is under the home), a sensitive name is refused as a pull
// refuses it, and the policy sees a pull of that one file, audited as a
// pull. A file larger than a page gets, on its first page, a signed
// download of the whole file while it is under transfer.maxFileBytes: a
// pull of the one file, snapshotted as transferPull snapshots (the file may
// be written under the download), else read in pages only. A caller that
// takes no URL (wantURL false) opens no pull: nothing is copied for a
// page it reads inline.
func (s *Server) resourcesFileRead(principal wire.Principal, path string, offset int64, wantURL bool) (mcpface.FilePage, *wire.Error) {
	if s.opt.Home == "" {
		return mcpface.FilePage{}, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "this daemon has no data root to keep a download in")
	}
	root, entry, e := fileRoot(path)
	if e != nil {
		s.auditTransfer(principal, "pull", "refused", e.Message, e.Data.Rule)
		return mcpface.FilePage{}, e
	}
	real, rel, e := resolveUnder(root, entry)
	if e != nil {
		s.auditTransfer(principal, "pull", "refused", e.Message, e.Data.Rule)
		return mcpface.FilePage{}, e
	}
	// The entry asked for and the file it is are both checked: a link
	// aliasing a secret names no secret, and reads one.
	rule := s.transfers().SensitivePath(entry)
	if rule == "" {
		rule = s.transfers().SensitivePath(filepath.ToSlash(rel))
	}
	if rule != "" {
		e := sensitiveRefusal(entry, rule)
		s.auditTransfer(principal, "pull", "refused", e.Message, e.Data.Rule)
		return mcpface.FilePage{}, e
	}
	info, err := os.Stat(real)
	if err != nil || !info.Mode().IsRegular() {
		return mcpface.FilePage{}, wire.Errf(wire.CodeInvalidParams, "path", "%s is not a file", path)
	}
	spelled, err := policyCwd(real)
	if err != nil {
		return mcpface.FilePage{}, s.internal(err)
	}
	if e := s.allowPull(principal, []string{spelled}); e != nil {
		return mcpface.FilePage{}, e
	}
	size := info.Size()
	// An offset is inside the file, or 0 of an empty one, whose page is
	// empty; past the end there is no page.
	if offset < 0 || offset > size || (offset == size && size > 0) {
		return mcpface.FilePage{}, wire.Errf(wire.CodeInvalidParams, "offset", "offset %d is not within %s (%d bytes)", offset, path, size)
	}
	page, err := readFilePage(real, size, offset, path)
	if err != nil {
		return mcpface.FilePage{}, s.internal(err)
	}
	if wantURL && size > mcpface.InlineMax && offset == 0 && size <= int64(s.opt.Config.Policy.Transfer.MaxFileBytes) {
		url, e := s.signedFile(principal, root, filepath.ToSlash(rel))
		if e != nil {
			// The page was read and the read was allowed: the download
			// the store refused is signedArtifact's audit row, and the
			// next pull says why.
			url = ""
		}
		page.URL = url
	} else {
		s.auditTransfer(principal, "pull", "ok", fmt.Sprintf("%s: %d bytes read inline at %d", path, min(size-offset, mcpface.InlineMax), offset), "")
	}
	return page, nil
}

// fileRoot is the root a file's path resolves under, resolved through
// its symlinks as a cwd is, and the entry resolveUnder takes: the home
// for home:// and ~/ (the entry as spelled), the absolute path's own
// directory (the entry as spelled), and the home for a relative one,
// spelled home:// as the face spells it. A directory that is not there
// is the pull's refusal, as resolveUnder answers a missing file.
func fileRoot(path string) (root, entry string, e *wire.Error) {
	p := strings.ReplaceAll(path, "\\", "/")
	switch {
	case strings.HasPrefix(p, "home://") || p == "~" || strings.HasPrefix(p, "~/"), filepath.IsAbs(filepath.FromSlash(p)):
		entry = p
	default:
		entry = "home://" + p
	}
	if !filepath.IsAbs(filepath.FromSlash(p)) {
		var err error
		if root, err = os.UserHomeDir(); err != nil {
			return "", "", wire.Errf(wire.CodeInvalidParams, "path", "%v", err)
		}
	} else {
		root = filepath.Dir(filepath.FromSlash(p))
	}
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", "", policyDenied("repos.allow", fmt.Sprintf("%s: %v", entry, err))
	}
	return real, entry, nil
}

// readFilePage reads the page of the file at real that starts at offset,
// from the file as it is: at most InlineMax bytes by ReadAt, as text
// when they are valid UTF-8 and as a blob otherwise, never both, with
// the sha256 of the bytes carried and not of the whole file, which no
// job vouches for.
func readFilePage(real string, size, offset int64, path string) (mcpface.FilePage, error) {
	// #nosec G304 -- real went through resolveUnder under the root and the policy's root rule.
	f, err := os.Open(real)
	if err != nil {
		return mcpface.FilePage{}, err
	}
	defer f.Close() //nolint:errcheck // read-only
	n := min(size-offset, mcpface.InlineMax)
	page := mcpface.FilePage{Size: size, Offset: offset}
	// An empty page (an empty file's) carries the digest of no bytes, as
	// every page carries the digest of what it holds.
	buf := make([]byte, n)
	if n > 0 {
		if _, err := f.ReadAt(buf, offset); err != nil {
			return mcpface.FilePage{}, err
		}
	}
	sum := sha256.Sum256(buf)
	page.PageSHA256 = "sha256:" + hex.EncodeToString(sum[:])
	if n > 0 {
		if utf8.Valid(buf) {
			page.Text = string(buf)
		} else {
			page.Blob = buf
		}
	}
	page.MIMEType = mimeByExtension(path)
	if page.MIMEType == "" {
		if page.Blob != nil {
			page.MIMEType = "application/octet-stream"
		} else {
			page.MIMEType = "text/plain"
		}
	}
	if next := offset + n; next < size {
		page.NextOffset = next
	}
	return page, nil
}
