package daemon

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/transfer"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// transferMethods are the transfer RPC methods (PROTOCOL section 8.3)
// and the three resource reads built on a pull (section 8.4), served once
// the daemon has a data root: the transfers live under it.
var transferMethods = []string{
	"reeve.transfer.manifest", "reeve.transfer.status", "reeve.transfer.finalize",
	"reeve.transfer.pull",
	"reeve.transfer.list", "reeve.transfer.discard",
	"reeve.transfer.fetch",
	"reeve.resources.list", "reeve.resources.read", "reeve.resources.file",
}

// chunkHeader carries a chunk's sha256 as hex on the upload endpoint.
const chunkHeader = "X-Reeve-Chunk-Sha256"

// chunkSlack is how far past one chunk the upload endpoint reads before
// refusing the body. The chunk endpoints are not JSON-RPC, so wire.MaxBody
// does not apply to them; a chunk is 4 MiB and this is the margin.
const chunkSlack = 64 << 10

// transfers is the daemon's transfer store: one per data root, limited
// by policy.transfer and reading the daemon's clock.
func (s *Server) transfers() *transfer.Store {
	t := s.opt.Config.Policy.Transfer
	return transfer.For(s.opt.Home, transfer.Config{
		MaxBytes:       int64(t.MaxBytes),
		MaxFileBytes:   int64(t.MaxFileBytes),
		ConfirmBytes:   int64(t.ConfirmBytes),
		SensitiveExtra: t.SensitiveExtra,
		PullTTL:        time.Duration(t.PullTTL),
		StoreMaxBytes:  int64(t.StoreMaxBytes),
		MaxFiles:       t.MaxFiles,
		Now:            s.opt.Now,
	})
}

// SweepTransfers removes every expired transfer (a receiving one after an
// hour, a committed one after seven days) and returns their ids. Every
// begin sweeps first; serve may also call it on a cadence.
func (s *Server) SweepTransfers() ([]string, error) {
	gone, err := s.transfers().Sweep()
	if err != nil {
		s.opt.Log.Error("transfer", "err", err)
	}
	return gone, err
}

// handleTransferMethod serves reeve.transfer.*: the surface gate comes
// before any dispatch, so a principal without the transfer surface stores
// nothing, and the policy decides the destination of a finalize and the
// paths of a pull.
func (s *Server) handleTransferMethod(req *wire.Request, principal wire.Principal) (any, *wire.Error) {
	if !principal.Owner && !slices.Contains(principal.Surfaces, policy.SurfaceTransfer) {
		e := wire.Errf(wire.CodePolicyDenied, "surface.transfer", "%s is not a surface granted to %s: pair with the surface granted: `reeve pair request --to <url> --surface %s`", policy.SurfaceTransfer, principal.Subject, policy.SurfaceTransfer)
		e.Data.Rule = "surface.transfer"
		return nil, e
	}
	// The next sweep: a transfer that outlived its retention is removed
	// before anything new opens. status answers the record as it is, so
	// an expired one reads as expired until then.
	switch req.Method {
	case "reeve.transfer.manifest":
		if err := s.sweepTransfers(); err != nil {
			return nil, err
		}
		var p struct {
			Manifest     *transfer.Manifest `json:"manifest"`
			TxID         string             `json:"txId"`
			ManifestHash string             `json:"manifestHash"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		return s.transferManifest(principal, p.Manifest, p.TxID, p.ManifestHash)
	case "reeve.transfer.status":
		id, e := transferIDParam(req)
		if e != nil {
			return nil, e
		}
		rec, e := s.ownedTransfer(principal, id)
		if e != nil {
			return nil, e
		}
		return statusAnswer(s.transfers().StatusOf(rec)), nil
	case "reeve.transfer.finalize":
		var p struct {
			TxID         string `json:"txId"`
			TransferID   string `json:"transferId"`
			ManifestHash string `json:"manifestHash"`
			Dest         string `json:"dest"`
			Overwrite    bool   `json:"overwrite"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		id := p.TxID
		if id == "" {
			id = p.TransferID
		}
		return s.transferFinalize(principal, id, p.ManifestHash, p.Dest, p.Overwrite)
	case "reeve.transfer.pull":
		if err := s.sweepTransfers(); err != nil {
			return nil, err
		}
		var p struct {
			JobID string   `json:"jobId"`
			Glob  string   `json:"glob"`
			Paths []string `json:"paths"`
			Cwd   string   `json:"cwd"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		return s.transferPull(principal, p.JobID, p.Glob, p.Paths, p.Cwd)
	case "reeve.transfer.list":
		if err := s.sweepTransfers(); err != nil {
			return nil, err
		}
		recs, e := s.transfers().List()
		if e != nil {
			return nil, e
		}
		if !principal.Owner {
			mine := recs[:0]
			for _, r := range recs {
				if r.Principal == principal.Subject {
					mine = append(mine, r)
				}
			}
			recs = mine
		}
		return map[string]any{"transfers": recs}, nil
	case "reeve.transfer.discard":
		id, e := transferIDParam(req)
		if e != nil {
			return nil, e
		}
		if _, e := s.ownedTransfer(principal, id); e != nil {
			return nil, e
		}
		if e := s.transfers().Discard(id); e != nil {
			return nil, e
		}
		s.auditTransfer(principal, "discard", "ok", id, "")
		return map[string]any{"transferId": id, "state": "discarded"}, nil
	case "reeve.transfer.fetch":
		return s.transferFetch(principal, req)
	case "reeve.resources.list":
		var p struct {
			JobID string `json:"jobId"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		return s.resourcesList(principal, p.JobID)
	case "reeve.resources.read":
		// A large artifact's first page opens a pull to sign: sweep first,
		// as a pull does.
		if err := s.sweepTransfers(); err != nil {
			return nil, err
		}
		var p struct {
			JobID  string `json:"jobId"`
			Name   string `json:"name"`
			Offset int64  `json:"offset"`
			// URL false is the stdio proxy, which would only drop the
			// signed download: none is signed, and a running job's large
			// artifact is not snapshotted for it.
			URL *bool `json:"url"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		return s.resourcesRead(principal, p.JobID, p.Name, p.Offset, p.URL == nil || *p.URL)
	case "reeve.resources.file":
		// A large file's first page opens a pull to sign: sweep first, as
		// a pull does. target is the proxy's routing, accepted and unused
		// here: this daemon is the node.
		if err := s.sweepTransfers(); err != nil {
			return nil, err
		}
		var p struct {
			Target string `json:"target"`
			Path   string `json:"path"`
			Offset int64  `json:"offset"`
			// URL false is the stdio proxy, which would only drop the
			// signed download: none is signed, and nothing is copied for it.
			URL *bool `json:"url"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		return s.resourcesFileRead(principal, p.Path, p.Offset, p.URL == nil || *p.URL)
	}
	return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q not found", req.Method)
}

// transferIDParam reads the transfer id off a method's params: txId as
// PROTOCOL 8.3 spells it, transferId as the store does.
func transferIDParam(req *wire.Request) (string, *wire.Error) {
	var p struct {
		TxID       string `json:"txId"`
		TransferID string `json:"transferId"`
	}
	if e := wire.DecodeParams(req, &p); e != nil {
		return "", e
	}
	id := p.TxID
	if id == "" {
		id = p.TransferID
	}
	if id == "" {
		return "", wire.Errf(wire.CodeInvalidParams, "txId", "txId is required")
	}
	return id, nil
}

// txStatus is what reeve.transfer.manifest and reeve.transfer.status
// answer: the transfer as the protocol spells it, with the hash to confirm
// or finalize with, where the chunks go, and the chunks not yet stored.
type txStatus struct {
	TxID          string            `json:"txId"`
	State         string            `json:"state"`
	Direction     string            `json:"direction"`
	Manifest      transfer.Manifest `json:"manifest"`
	ManifestHash  string            `json:"manifestHash"`
	NeedsConfirm  bool              `json:"needsConfirm"`
	UploadBase    string            `json:"uploadBase,omitempty"`
	Excluded      []wire.Excluded   `json:"excluded"`
	Missing       []int             `json:"missing"`
	ReceivedBytes int64             `json:"receivedBytes"`
	Received      []int             `json:"received"`
	TotalBytes    int64             `json:"totalBytes"`
	Files         int               `json:"files"`
	Sensitive     bool              `json:"sensitive"`
	ExpiresAt     time.Time         `json:"expiresAt"`
}

// statusAnswer is the record's status in the protocol's spelling.
func statusAnswer(st *transfer.Status) txStatus {
	return txStatus{
		TxID: st.TransferID, State: st.State, Direction: st.Direction, Manifest: st.Manifest,
		ManifestHash: st.Manifest.ManifestHash, NeedsConfirm: st.NeedsConfirm, UploadBase: st.UploadBase,
		Excluded: st.Excluded, Missing: st.Missing, ReceivedBytes: st.ReceivedBytes, Received: st.ReceivedChunks,
		TotalBytes: st.Manifest.TotalBytes, Files: len(st.Manifest.Files), Sensitive: st.Manifest.Sensitive,
		ExpiresAt: st.ExpiresAt,
	}
}

// sweepTransfers is SweepTransfers as a wire error.
func (s *Server) sweepTransfers() *wire.Error {
	if _, err := s.SweepTransfers(); err != nil {
		return s.internal(err)
	}
	return nil
}

// ownedTransfer is a transfer record its caller may touch: the owner's are
// all of them, a paired principal's only its own.
func (s *Server) ownedTransfer(principal wire.Principal, id string) (*transfer.Record, *wire.Error) {
	rec, e := s.transfers().Get(id)
	if e != nil {
		return nil, e
	}
	if !principal.Owner && rec.Principal != principal.Subject {
		return nil, policyDenied("transfer.principal", "the transfer belongs to another principal")
	}
	return rec, nil
}

// transferManifest is reeve.transfer.manifest (PROTOCOL 8.3): with a
// manifest it opens a push, confirming when the manifest asks for a
// confirmation and receiving otherwise, and answers where the chunks go;
// with txId and manifestHash it confirms one that waited. Every refusal (a
// sensitive path, a limit, a malformed manifest) comes before any byte is
// stored, and is audited.
func (s *Server) transferManifest(principal wire.Principal, m *transfer.Manifest, txID, manifestHash string) (any, *wire.Error) {
	if txID != "" {
		if _, e := s.ownedTransfer(principal, txID); e != nil {
			return nil, e
		}
		rec, e := s.transfers().Confirm(txID, manifestHash)
		if e != nil {
			s.auditTransfer(principal, "manifest.confirm", "refused", txID+": "+e.Message, e.Data.Reason)
			return nil, e
		}
		s.auditTransfer(principal, "manifest.confirm", "ok", fmt.Sprintf("%s confirmed, manifest %s", txID, rec.Manifest.ManifestHash), "")
		return statusAnswer(s.transfers().StatusOf(rec)), nil
	}
	if m == nil {
		return nil, wire.Errf(wire.CodeInvalidParams, "manifest", "params.manifest is required")
	}
	rec, e := s.transfers().Begin(transfer.DirectionPush, principal.Subject, *m)
	if e != nil {
		s.auditTransfer(principal, "manifest", "refused", e.Message, e.Data.Rule)
		return nil, e
	}
	s.auditTransfer(principal, "manifest", "ok", fmt.Sprintf("%s %d files, %d bytes, manifest %s", rec.TransferID, len(rec.Manifest.Files), rec.Manifest.TotalBytes, rec.Manifest.ManifestHash), "")
	return statusAnswer(s.transfers().StatusOf(rec)), nil
}

// transferFinalize is reeve.transfer.finalize: the manifest hash must be
// the one the manifest call answered, the transfer is verified whole and
// lands under home://inbox/TX, or under dest when the caller names one
// (then the policy decides the destination first, as for any write).
func (s *Server) transferFinalize(principal wire.Principal, id, manifestHash, dest string, overwrite bool) (any, *wire.Error) {
	if manifestHash == "" {
		return nil, wire.Errf(wire.CodeInvalidParams, "manifestHash", "manifestHash is required")
	}
	if _, e := s.ownedTransfer(principal, id); e != nil {
		return nil, e
	}
	staged := "inbox/" + id
	if dest != "" {
		plan := wire.Plan{Op: wire.OpTransferPush, Transfer: &wire.TransferPlan{Direction: wire.OpTransferPush, Dest: dest}}
		if d := s.opt.Policy.Evaluate(principal, plan); !d.Allowed {
			s.auditTransfer(principal, "finalize", "refused", id+": "+d.Detail, d.Rule)
			return nil, toWireError(d.Err(""))
		}
		staged = dest
	} else {
		// The inbox is the daemon's own area: no destination rule.
		dest = "home://inbox/" + id
	}
	real, err := destTarget(dest)
	if err != nil {
		s.auditTransfer(principal, "finalize", "refused", id+": "+err.Error(), "repos.allow")
		return nil, policyDenied("repos.allow", err.Error())
	}
	sum, e := s.transfers().Finalize(id, manifestHash, real, overwrite)
	if e != nil {
		s.auditTransfer(principal, "finalize", "refused", fmt.Sprintf("%s: %s", id, e.Message), e.Data.Reason)
		return nil, e
	}
	s.auditTransfer(principal, "finalize", "ok", fmt.Sprintf("%s: %d files, %d bytes -> %s, manifest %s", id, sum.Files, sum.Bytes, staged, manifestHash), "")
	ans := map[string]any{"txId": id, "staged": staged, "files": sum.Files, "bytes": sum.Bytes}
	if rec, e := s.transfers().Get(id); e == nil {
		ans["state"], ans["expiresAt"] = rec.State, rec.ExpiresAt
	}
	return ans, nil
}

// destTarget resolves a destination to its real directory without creating
// it: finalize hands the path to the store, which creates it only once the
// transfer verified whole, so a refused one leaves nothing behind. A
// home:// path's deepest existing ancestor is resolved and found to be
// under the home first: a symlink planted on the way would otherwise lead
// the store's MkdirAll out of it. An absolute path must exist.
// exec.ResolveDir then checks the result as it checks a cwd.
func destTarget(dest string) (string, error) {
	p := strings.ReplaceAll(dest, "\\", "/")
	if strings.HasPrefix(p, "home://") || p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("home directory: %w", err)
		}
		rel := strings.TrimPrefix(strings.TrimPrefix(p, "home://"), "~")
		abs := filepath.Join(home, filepath.FromSlash(rel))
		if filepath.IsAbs(rel) || escapesPath(home, abs) {
			return "", fmt.Errorf("%s resolves outside the home directory", dest)
		}
		target, err := underRealAncestor(home, abs)
		if err != nil {
			return "", fmt.Errorf("%s: %w", dest, err)
		}
		return target, nil
	}
	if !filepath.IsAbs(filepath.FromSlash(p)) {
		return "", fmt.Errorf("%s is neither under home:// nor absolute", dest)
	}
	return exec.ResolveDir(dest)
}

// underRealAncestor is abs with its deepest existing ancestor resolved
// through its symlinks, which must stay under root. The rest of the path
// does not exist yet, so nothing on it can be a symlink.
func underRealAncestor(root, abs string) (string, error) {
	cur, tail := abs, ""
	for {
		if _, err := os.Lstat(cur); err == nil {
			break
		}
		tail = filepath.Join(filepath.Base(cur), tail)
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", fmt.Errorf("%s does not exist", abs)
		}
		cur = parent
	}
	real, err := filepath.EvalSymlinks(cur)
	if err != nil {
		return "", err
	}
	if info, err := os.Stat(real); err != nil || !info.IsDir() {
		return "", fmt.Errorf("%s is not a directory", cur)
	}
	// The root itself may be a symlink (/var on macOS): compare real to real.
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	if escapesPath(realRoot, real) {
		return "", fmt.Errorf("%s is a symlink out of the home directory", cur)
	}
	return filepath.Join(real, tail), nil
}

// transferPull is reeve.transfer.pull, in two forms. By job and glob: the
// artifacts of a job under its artifact directory (the data root's
// artifacts/JOB, where exec and delegate leave a job's files) the glob
// names (a secret-looking name is left out, since nobody asked for it by
// name). By paths under cwd (home:// by default), each resolved under
// its root and accepted by the policy, an entry with a glob character
// expanded under cwd first. Either form ends in one of two pulls: a job
// that ended keeps its artifacts in place (immutable by contract,
// PROTOCOL 8.5) and a download reads them where they are; a running job's
// artifacts, and a pull by paths, are copied while they are hashed, so a
// download answers the manifest's bytes whatever the source does
// afterwards. The store refuses sensitive names and limits before
// anything is stored, and the answer carries one signed URL per
// artifact, so a plain HTTP client can download without a principal.
func (s *Server) transferPull(principal wire.Principal, jobID, glob string, paths []string, cwd string) (any, *wire.Error) {
	snapshot := true
	if jobID != "" {
		if len(paths) > 0 || cwd != "" {
			return nil, wire.Errf(wire.CodeInvalidParams, "jobId", "jobId names a job; paths and cwd name files")
		}
		if !validJobID(jobID) {
			return nil, wire.Errf(wire.CodeInvalidParams, "jobId", "jobId %q is not a job id", jobID)
		}
		job, _, err := s.opt.Jobs.Job(jobID)
		if err != nil {
			return nil, wire.Errf(wire.CodeInvalidParams, "jobId", "job %q: %v", jobID, err)
		}
		// An ended job's artifacts are immutable: they are read in place.
		switch job.State {
		case wire.JobCompleted, wire.JobFailed, wire.JobCanceled, wire.JobRejected:
			snapshot = false
		}
		cwd = filepath.ToSlash(s.artifactDir(jobID))
		paths = nil
		root, err := exec.ResolveDir(cwd)
		if err != nil {
			return nil, wire.Errf(wire.CodeInvalidParams, "jobId", "job %q has no artifact directory: %v", jobID, err)
		}
		all, err := transfer.Walk(root, nil)
		if err != nil {
			return nil, wire.Errf(wire.CodeInvalidParams, "jobId", "job %q has no artifact directory: %v", jobID, err)
		}
		for _, p := range all {
			if s.transfers().SensitivePath(p) != "" {
				continue
			}
			if glob == "" || transfer.MatchGlob(glob, p) {
				paths = append(paths, p)
			}
		}
		if len(paths) == 0 {
			return nil, wire.Errf(wire.CodeInvalidParams, "glob", "no artifact of job %s matches %q", jobID, glob)
		}
	}
	if len(paths) == 0 {
		return nil, wire.Errf(wire.CodeInvalidParams, "paths", "paths is required")
	}
	if cwd == "" {
		var e *wire.Error
		if cwd, e = pullRootFor(paths); e != nil {
			return nil, e
		}
	}
	root, err := exec.ResolveDir(cwd)
	if err != nil {
		return nil, wire.Errf(wire.CodeInvalidParams, "cwd", "%v", err)
	}
	// A glob in paths names the files under cwd it matches; a spelled
	// path stays as it is. (A job's own file names are never globs.)
	if jobID == "" {
		expanded, globs := make([]string, 0, len(paths)), []string{}
		limit := s.opt.Config.Policy.Transfer.MaxFiles
		for _, p := range paths {
			if !strings.ContainsAny(p, "*?[") {
				expanded = append(expanded, p)
				continue
			}
			globs = append(globs, p)
			matches, e := s.expandGlob(root, cwd, p, limit)
			if e != nil {
				if e.Data.Rule != "" {
					s.auditTransfer(principal, "pull", "refused", e.Data.Detail, e.Data.Rule)
				}
				return nil, e
			}
			expanded = append(expanded, matches...)
		}
		if len(expanded) == 0 {
			return nil, wire.Errf(wire.CodeInvalidParams, "paths", "no file under %s matches %s", cwd, quoted(globs))
		}
		paths = expanded
	}
	// One file once, in lexical order, whatever the ways it was named: the
	// real file and the first path that named it.
	files := map[string][2]string{}
	for _, p := range paths {
		real, rel, perr := resolveUnder(root, p)
		if perr != nil {
			s.auditTransfer(principal, "pull", "refused", perr.Message, perr.Data.Rule)
			return nil, perr
		}
		if _, seen := files[filepath.ToSlash(rel)]; !seen {
			files[filepath.ToSlash(rel)] = [2]string{real, p}
		}
	}
	rels := make([]string, 0, len(files))
	for rel := range files {
		rels = append(rels, rel)
	}
	slices.Sort(rels)
	// Spell each file the way the policy does: home://<rel> under the home.
	// A link names a file by another path than it was asked for; the
	// refusal says both, so the audit shows what the caller sent.
	policyPaths := make([]string, 0, len(rels))
	asked := []string{}
	for _, rel := range rels {
		spelled, err := policyCwd(files[rel][0])
		if err != nil {
			return nil, s.internal(err)
		}
		policyPaths = append(policyPaths, spelled)
		if a := files[rel][1]; a != spelled {
			asked = append(asked, a)
		}
	}
	plan := wire.Plan{Op: wire.OpTransferPull, Transfer: &wire.TransferPlan{Direction: wire.OpTransferPull, Paths: policyPaths}}
	if d := s.opt.Policy.Evaluate(principal, plan); !d.Allowed {
		detail := d.Detail
		if len(asked) > 0 {
			detail = fmt.Sprintf("%s; asked for as %s", detail, quoted(asked))
		}
		s.auditTransfer(principal, "pull", "refused", detail, d.Rule)
		e := toWireError(d.Err(""))
		e.Data.Detail = detail
		return nil, e
	}
	var rec *transfer.Record
	var e *wire.Error
	if snapshot {
		rec, e = s.transfers().BeginPullSnapshot(principal.Subject, root, rels)
	} else {
		rec, e = s.transfers().BeginPull(principal.Subject, root, rels, nil)
	}
	if e != nil {
		s.auditTransfer(principal, "pull", "refused", e.Message, e.Data.Rule)
		return nil, e
	}
	s.auditTransfer(principal, "pull", "ok", fmt.Sprintf("%s %d files %d bytes, manifest %s", rec.TransferID, len(rec.Manifest.Files), rec.Manifest.TotalBytes, rec.Manifest.ManifestHash), "")
	base := "/v1/transfer/" + rec.TransferID
	key := transfer.URLKey(s.opt.Key)
	exp := transfer.Expiry(s.opt.Now())
	urls := make([]map[string]any, 0, len(rec.Manifest.Files))
	for _, f := range rec.Manifest.Files {
		sig := transfer.Sign(key, rec.TransferID, transfer.SubjectFile(f.Path), exp)
		u := fmt.Sprintf("%s/file?path=%s&exp=%d&sig=%s", base, url.QueryEscape(f.Path), exp, sig)
		urls = append(urls, map[string]any{"path": f.Path, "size": f.Size, "sha256": f.SHA256, "url": u})
	}
	return map[string]any{"txId": rec.TransferID, "state": rec.State, "snapshot": rec.Snapshot, "manifest": rec.Manifest, "expiresAt": rec.ExpiresAt, "downloadBase": base + "/", "urls": urls}, nil
}

// pullRootFor is the cwd a pull by paths takes when none was named: the
// home, or the shallowest directory of the paths when every one is
// absolute, so that paths: ["/var/log/app.log"] needs no cwd. One pull
// reads under one root, so each path must lie under that directory, and a
// relative path beside an absolute one needs the cwd said.
func pullRootFor(paths []string) (string, *wire.Error) {
	abs, rel := make([]string, 0, len(paths)), []string{}
	for _, p := range paths {
		p = strings.ReplaceAll(p, "\\", "/")
		if filepath.IsAbs(p) {
			abs = append(abs, p)
		} else {
			rel = append(rel, p)
		}
	}
	if len(abs) == 0 {
		return "home://", nil
	}
	if len(rel) > 0 {
		return "", wire.Errf(wire.CodeInvalidParams, "cwd", "a relative path needs a cwd beside an absolute one: %s", quoted(rel))
	}
	root := shallowestDir(abs)
	for _, p := range abs {
		if escapesPath(filepath.FromSlash(root), filepath.FromSlash(p)) {
			return "", wire.Errf(wire.CodeInvalidParams, "cwd", "%s is not under %s: pull the files of one directory at a time, or name the cwd", p, root)
		}
	}
	return root, nil
}

// shallowestDir is the directory of the fewest path components among the
// paths' directories, ties by the first spelled: the root a pull of
// absolute paths reads under. A component count, not a slash count, so a
// drive root (C:/) is shallower than its subdirectory whatever the
// order the paths came in.
func shallowestDir(paths []string) string {
	root := ""
	best := 0
	for _, p := range paths {
		d := filepath.ToSlash(filepath.Dir(p))
		n := len(fields(d))
		if root == "" || n < best {
			root, best = d, n
		}
	}
	return root
}

// fields is a slash path's non-empty components.
func fields(p string) []string {
	var out []string
	for _, f := range strings.Split(p, "/") {
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}

// expandGlob lists the files under root that the glob names, each as its
// slash-relative path to root in the walk's lexical order, through
// transfer.MatchGlob: directories, links and other entries that are no
// regular file are skipped whatever their names, and a secret-looking
// name is skipped as a pull by job leaves it. The walk
// starts where the pattern's literal prefix ends (`sub/*.txt` never reads
// the rest of cwd; `**` reads all of it), stops once limit+1 files are
// collected, so a glob over a tree of any size is refused as more than
// policy.transfer.maxFiles before the walk runs through it, and is cut by
// globWalkDeadline, so a pattern over a home directory cannot hold the
// call for as long as the disk takes. cwd is the caller's spelling of
// root, for the messages.
func (s *Server) expandGlob(root, cwd, pattern string, limit int) ([]string, *wire.Error) {
	// A glob names files under cwd; an absolute one names none of them.
	if strings.HasPrefix(pattern, "home://") || strings.HasPrefix(pattern, "~") || strings.HasPrefix(pattern, "/") || filepath.IsAbs(pattern) {
		return nil, wire.Errf(wire.CodeInvalidParams, "paths", "a glob is relative to cwd: %q", pattern)
	}
	pattern = strings.ReplaceAll(pattern, "\\", "/")
	start := root
	if i := strings.IndexAny(pattern, "*?["); i > 0 {
		if j := strings.LastIndex(pattern[:i], "/"); j >= 0 {
			start = filepath.Join(root, filepath.FromSlash(pattern[:j]))
			if rel, err := filepath.Rel(root, start); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return nil, wire.Errf(wire.CodeInvalidParams, "paths", "a glob is relative to cwd: %q", pattern)
			}
		}
	}
	var matches []string
	began := time.Now()
	err := filepath.WalkDir(start, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if time.Since(began) > globWalkDeadline {
			return errGlobWalk
		}
		// A directory, a link, a socket or a device names no file to copy:
		// the file a link points at is pulled by its real path.
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !transfer.MatchGlob(pattern, rel) || s.transfers().SensitivePath(rel) != "" {
			return nil
		}
		matches = append(matches, rel)
		if len(matches) > limit {
			return filepath.SkipAll
		}
		return nil
	})
	if errors.Is(err, errGlobWalk) {
		return nil, wire.Errf(wire.CodeInvalidParams, "paths", "the glob %q under %s took longer than %s to walk; name a narrower cwd", pattern, cwd, globWalkDeadline)
	}
	if err != nil {
		return nil, wire.Errf(wire.CodeInvalidParams, "paths", "the glob %q under %s: %v", pattern, cwd, err)
	}
	if len(matches) > limit {
		return nil, policyDenied("transfer.maxFiles", fmt.Sprintf("the glob %q names more than policy.transfer.maxFiles (%d) files; narrow it or raise the limit", pattern, limit))
	}
	return matches, nil
}

// globWalkDeadline is how long a glob's walk may read the tree before it
// is refused by name. A var for the tests.
var globWalkDeadline = 10 * time.Second

// errGlobWalk is the walk's own stop once past the deadline.
var errGlobWalk = errors.New("the walk outlived its deadline")

// quoted is the list in a message: "a", "b".
func quoted(list []string) string {
	quoted := make([]string, len(list))
	for i, s := range list {
		quoted[i] = strconv.Quote(s)
	}
	return strings.Join(quoted, ", ")
}

// validJobID is a job id as the store spells it: letters, digits, dash
// and underscore, so a path never rides in through one.
func validJobID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	letter := func(c rune) bool {
		return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
	}
	return strings.IndexFunc(id, func(c rune) bool { return !letter(c) }) == -1
}

// resolveUnder resolves one pull path against root and answers the file's
// real path and its root-relative path. A relative path is joined under
// root; a home://, ~ or absolute path is resolved on its own. After the
// symlinks the file must lie under root, so a link out of the allowed
// roots never reads what it points to. A path that cannot be spelled at
// all is invalid_params; one that leaves the roots is policy_denied with
// the repos.allow rule.
func resolveUnder(root, p string) (real, rel string, e *wire.Error) {
	p = strings.ReplaceAll(p, "\\", "/")
	if p == "" || strings.ContainsAny(p, "\x00") {
		return "", "", wire.Errf(wire.CodeInvalidParams, "path", "path %q is empty or has a NUL", p)
	}
	// The detail is the path and how it left the roots: the audit row and
	// the client's answer both read it, and the rule's name is already
	// in data.rule.
	outside := func(format string, args ...any) *wire.Error {
		return policyDenied("repos.allow", fmt.Sprintf(format, args...))
	}
	var abs string
	switch {
	case strings.HasPrefix(p, "home://") || p == "~" || strings.HasPrefix(p, "~/"):
		home, herr := os.UserHomeDir()
		if herr != nil {
			return "", "", wire.Errf(wire.CodeInvalidParams, "path", "%v", herr)
		}
		abs = filepath.Join(home, filepath.FromSlash(strings.TrimPrefix(strings.TrimPrefix(p, "home://"), "~")))
	case filepath.IsAbs(p):
		abs = filepath.FromSlash(p)
	default:
		abs = filepath.Join(root, filepath.FromSlash(p))
		if escapesPath(root, abs) {
			return "", "", outside("%s leaves the allowed roots", p)
		}
	}
	real, herr := filepath.EvalSymlinks(abs)
	if herr != nil {
		return "", "", outside("%s: %v", p, herr)
	}
	rel, herr = filepath.Rel(root, real)
	if herr != nil {
		return "", "", outside("%s resolves outside the allowed roots", p)
	}
	if info, serr := os.Stat(real); serr != nil || !info.Mode().IsRegular() {
		return "", "", wire.Errf(wire.CodeInvalidParams, "path", "%s is not a file", p)
	}
	// The policy matched the path, not where its symlinks point.
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", "", outside("%s resolves outside the allowed roots", p)
	}
	return real, rel, nil
}

// escapesPath reports whether p is not under root.
func escapesPath(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	return err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// auditTransfer records a transfer decision: the manifest summary, never
// a file's content.
func (s *Server) auditTransfer(p wire.Principal, op, outcome, detail, rule string) {
	if s.opt.Audit == nil {
		return
	}
	if _, err := s.opt.Audit.Append(audit.Row{Kind: "transfer", Op: op, Principal: p.Subject, OnBehalfOf: p.OnBehalfOf, Target: s.opt.Config.Node.Name, Rule: rule, Outcome: outcome, Detail: detail}); err != nil {
		s.opt.Log.Error("audit", "err", err)
	}
}

// The binary endpoints. They are not JSON-RPC, so the refusals are a
// JSON-RPC error body under an HTTP status a plain client understands:
// 403 for a signature or a surface, 404 an unknown transfer or path, 409
// a refused chunk, 410 an expired or committed one, 413 a body over the
// cap.

// handleChunkPut stores one chunk of a push: PUT /v1/transfer/{tx}/chunk/{n}.
func (s *Server) handleChunkPut(w http.ResponseWriter, r *http.Request) {
	id, n, rpcErr := s.chunkTarget(r)
	if rpcErr != nil {
		s.writeTransferError(w, r, rpcErr)
		return
	}
	if _, rpcErr = s.transferPrincipal(r, id); rpcErr != nil {
		s.writeTransferError(w, r, rpcErr)
		return
	}
	if r.ContentLength > transfer.ChunkSize+chunkSlack {
		s.writeTransferError(w, r, wire.Errf(wire.CodeInvalidParams, "chunk_too_large", "a chunk is %d bytes at most", transfer.ChunkSize))
		return
	}
	body := &cappedBody{Reader: http.MaxBytesReader(w, r.Body, transfer.ChunkSize+chunkSlack)}
	rec, rpcErr := s.transfers().PutChunk(id, n, body, r.Header.Get(chunkHeader))
	if rpcErr != nil {
		if body.tooBig {
			rpcErr = wire.Errf(wire.CodeInvalidParams, "chunk_too_large", "a chunk is %d bytes at most", transfer.ChunkSize)
			s.writeTransferError(w, r, rpcErr)
			return
		}
		s.writeTransferError(w, r, rpcErr)
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"received": rec.ReceivedChunks})
}

// cappedBody notes when the body reader refused more than its cap.
type cappedBody struct {
	io.Reader
	tooBig bool
}

func (c *cappedBody) Read(p []byte) (int, error) {
	n, err := c.Reader.Read(p)
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		c.tooBig = true
	}
	return n, err
}

// handleChunkGet serves one chunk of a committed transfer.
func (s *Server) handleChunkGet(w http.ResponseWriter, r *http.Request) {
	id, n, rpcErr := s.chunkTarget(r)
	if rpcErr != nil {
		s.writeTransferError(w, r, rpcErr)
		return
	}
	subject := transfer.SubjectChunk(n)
	if _, rpcErr = s.authorizeTransferRead(r, id, subject); rpcErr != nil {
		s.writeTransferError(w, r, rpcErr)
		return
	}
	rc, size, e := s.transfers().ReadChunk(id, n)
	if e != nil {
		s.writeTransferError(w, r, e)
		return
	}
	defer rc.Close() //nolint:errcheck // read-only
	s.serveBytes(w, "application/octet-stream", size, rc)
}

// handleTransferFile serves one manifest file: GET /v1/transfer/{tx}/file?path=&exp=&sig=.
// A pull's file is the one on-disk file (its snapshot's or its source's),
// served through http.ServeContent: a plain GET answers the bytes, a
// Range request a 206 with Content-Range (RFC 9110), If-Range and
// If-None-Match the ETag of the file's sha256, so curl -C - and wget -c
// resume against the signed URL with no reeve code on the client. The
// zero modtime keeps Last-Modified and If-Modified-Since out of it: the
// bytes are the manifest's, not a file's modtime. A push's file spans
// chunks and streams as before, with no ranges and no ETag.
func (s *Server) handleTransferFile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("tx")
	p := r.URL.Query().Get("path")
	if _, rpcErr := s.authorizeTransferRead(r, id, transfer.SubjectFile(p)); rpcErr != nil {
		s.writeTransferError(w, r, rpcErr)
		return
	}
	f, file, e := s.transfers().OpenSeekable(id, p)
	if e != nil {
		s.writeTransferError(w, r, e)
		return
	}
	if file != nil {
		defer file.Close() //nolint:errcheck // read-only
		s.transfers().Touch(id)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("ETag", `"`+strings.TrimPrefix(f.SHA256, "sha256:")+`"`)
		http.ServeContent(w, r, p, time.Time{}, file)
		return
	}
	// A push's file spans chunks: it streams as before, no ranges.
	_, rc, e := s.transfers().OpenFile(id, p)
	if e != nil {
		s.writeTransferError(w, r, e)
		return
	}
	defer rc.Close() //nolint:errcheck // read-only
	s.serveBytes(w, "application/octet-stream", f.Size, rc)
}

// handleTransferBundle streams the manifest as a tar archive.
func (s *Server) handleTransferBundle(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("tx")
	if _, rpcErr := s.authorizeTransferRead(r, id, transfer.SubjectBundle); rpcErr != nil {
		s.writeTransferError(w, r, rpcErr)
		return
	}
	w.Header().Set("Content-Type", "application/x-tar")
	w.WriteHeader(http.StatusOK)
	if e := s.transfers().WriteTar(w, id); e != nil {
		// Headers are gone; the short body is what the client sees, and
		// the tar's end marker is missing, so it cannot mistake it.
		s.logTransfer(r, e)
	}
}

// chunkTarget reads the transfer id and chunk index off the path.
func (s *Server) chunkTarget(r *http.Request) (string, int, *wire.Error) {
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil || n < 0 {
		return "", 0, wire.Errf(wire.CodeInvalidParams, "chunk_index", "chunk index %q", r.PathValue("n"))
	}
	return r.PathValue("tx"), n, nil
}

// transferPrincipal resolves the caller, checks the transfer surface and
// then the transfer's ownership: a paired principal may touch only its own.
func (s *Server) transferPrincipal(r *http.Request, id string) (*transfer.Record, *wire.Error) {
	principal, ok, err := s.principal(r)
	if err != nil || !ok {
		return nil, wire.NewError(wire.CodePrincipalUnknown, "principal_unknown", "no identity for the caller: pair with this node first: `reeve pair request --to https://<host>:4747`, or call over the control endpoint as the owner")
	}
	if !principal.Owner && !slices.Contains(principal.Surfaces, policy.SurfaceTransfer) {
		return nil, policyDenied("surface.transfer", "transfer is not a surface granted to "+principal.Subject)
	}
	return s.ownedTransfer(principal, id)
}

// authorizeTransferRead admits a reader: a valid signature over (id,
// subject, exp) in the query string, which is what a signed download URL
// carries, or a principal holding the transfer surface that owns the
// transfer.
func (s *Server) authorizeTransferRead(r *http.Request, id, subject string) (*transfer.Record, *wire.Error) {
	q := r.URL.Query()
	if sig := q.Get("sig"); sig != "" {
		exp, err := strconv.ParseInt(q.Get("exp"), 10, 64)
		if err != nil {
			return nil, wire.NewError(wire.CodePolicyDenied, "url_signature", "bad signature: exp is not a unix time; use the url the daemon signed, unchanged")
		}
		if err := transfer.Verify(transfer.URLKey(s.opt.Key), id, subject, exp, sig, s.opt.Now()); err != nil {
			if errors.Is(err, transfer.ErrURLExpired) {
				return nil, wire.Errf(wire.CodePolicyDenied, "url_expired", "%v; read the artifact again: the url the daemon signed expires, and a fresh read signs a new one", err)
			}
			return nil, wire.Errf(wire.CodePolicyDenied, "url_signature", "%v; use the url the daemon signed, unchanged", err)
		}
		rec, e := s.transfers().Get(id)
		if e != nil {
			return nil, e
		}
		return rec, nil
	}
	return s.transferPrincipal(r, id)
}

// transferStatus is the HTTP status of a transfer refusal.
func transferStatus(e *wire.Error) int {
	switch e.Data.Reason {
	case "tx_expired":
		return http.StatusGone
	case "transfer_unknown", "path", "transferId", "chunk_range":
		return http.StatusNotFound
	case "tx_limit", "chunk_too_large":
		return http.StatusRequestEntityTooLarge
	case "principal_unknown":
		return http.StatusUnauthorized
	case "url_signature", "url_expired", "policy_denied":
		return http.StatusForbidden
	case "chunk_index":
		return http.StatusBadRequest
	}
	if e.Code == wire.CodeTransferFailed {
		return http.StatusConflict
	}
	if e.Code == wire.CodeInvalidParams {
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}

func (s *Server) writeTransferError(w http.ResponseWriter, r *http.Request, e *wire.Error) {
	s.logTransfer(r, e)
	s.writeError(w, transferStatus(e), wire.NullID, e)
}

func (s *Server) logTransfer(r *http.Request, e *wire.Error) {
	s.opt.Log.Info("transfer", "method", r.Method, "path", r.URL.Path, "code", e.Code, "reason", errorReason(e))
}

// serveBytes writes n bytes of r with their length known up front.
func (s *Server) serveBytes(w http.ResponseWriter, contentType string, n int64, r io.Reader) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, r); err != nil {
		s.opt.Log.Warn("transfer write", "err", err.Error())
	}
}
