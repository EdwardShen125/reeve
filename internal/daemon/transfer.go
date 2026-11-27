package daemon

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/transfer"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// transferMethods are the transfer RPC methods (PROTOCOL section 8.3),
// served once the daemon has a data root: the transfers live under it.
var transferMethods = []string{
	"reeve.transfer.push.begin", "reeve.transfer.push.commit", "reeve.transfer.push.finalize",
	"reeve.transfer.pull.begin",
	"reeve.transfer.status", "reeve.transfer.list", "reeve.transfer.discard",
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
		SensitiveExtra: t.SensitiveExtra,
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
		e := wire.Errf(wire.CodePolicyDenied, "surface.transfer", "%s is not a surface granted to %s", policy.SurfaceTransfer, principal.Subject)
		e.Data.Rule = "surface.transfer"
		return nil, e
	}
	// The next sweep: a transfer that outlived its retention is removed
	// before anything new opens. status answers the record as it is, so
	// an expired one reads as expired until then.
	switch req.Method {
	case "reeve.transfer.push.begin":
		if err := s.sweepTransfers(); err != nil {
			return nil, err
		}
		var p struct {
			Manifest transfer.Manifest `json:"manifest"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		return s.transferPushBegin(principal, p.Manifest)
	case "reeve.transfer.push.commit":
		var p struct {
			TransferID string `json:"transferId"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		return s.transferCommit(principal, p.TransferID)
	case "reeve.transfer.push.finalize":
		var p struct {
			TransferID string `json:"transferId"`
			Dest       string `json:"dest"`
			Overwrite  bool   `json:"overwrite"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		return s.transferFinalize(principal, p.TransferID, p.Dest, p.Overwrite)
	case "reeve.transfer.pull.begin":
		if err := s.sweepTransfers(); err != nil {
			return nil, err
		}
		var p struct {
			Paths []string `json:"paths"`
			Cwd   string   `json:"cwd"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		return s.transferPullBegin(principal, p.Paths, p.Cwd)
	case "reeve.transfer.status":
		var p struct {
			TransferID string `json:"transferId"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		rec, e := s.ownedTransfer(principal, p.TransferID)
		if e != nil {
			return nil, e
		}
		return rec, nil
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
		var p struct {
			TransferID string `json:"transferId"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		if _, e := s.ownedTransfer(principal, p.TransferID); e != nil {
			return nil, e
		}
		if e := s.transfers().Discard(p.TransferID); e != nil {
			return nil, e
		}
		s.auditTransfer(principal, "discard", "ok", p.TransferID, "")
		return map[string]any{"transferId": p.TransferID, "state": "discarded"}, nil
	}
	return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q not found", req.Method)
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

// transferPushBegin opens a receiving transfer for a manifest. Every
// refusal (sensitive path, limits, malformed manifest) is the store's,
// made before any byte is stored, and is audited.
func (s *Server) transferPushBegin(principal wire.Principal, m transfer.Manifest) (any, *wire.Error) {
	if len(m.Files) == 0 && m.TotalBytes == 0 && m.ChunkSize == 0 && m.Root == "" {
		return nil, wire.Errf(wire.CodeInvalidParams, "manifest", "params.manifest is required")
	}
	rec, e := s.transfers().Begin(transfer.DirectionPush, principal.Subject, m)
	if e != nil {
		s.auditTransfer(principal, "push.begin", "refused", e.Message, e.Data.Rule)
		return nil, e
	}
	s.auditTransfer(principal, "push.begin", "ok", fmt.Sprintf("%d files, %d bytes, manifest %s", len(rec.Manifest.Files), rec.Manifest.TotalBytes, rec.Manifest.ManifestHash), "")
	return map[string]any{
		"transferId": rec.TransferID, "state": rec.State, "chunkSize": transfer.ChunkSize,
		"expiresAt": rec.ExpiresAt, "manifestHash": rec.Manifest.ManifestHash,
		"totalBytes": rec.Manifest.TotalBytes, "files": len(rec.Manifest.Files), "sensitive": rec.Manifest.Sensitive,
	}, nil
}

// transferCommit verifies a push whole and commits it.
func (s *Server) transferCommit(principal wire.Principal, id string) (any, *wire.Error) {
	if _, e := s.ownedTransfer(principal, id); e != nil {
		return nil, e
	}
	rec, e := s.transfers().Commit(id)
	if e != nil {
		s.auditTransfer(principal, "push.commit", "refused", e.Message, e.Data.Reason)
		return nil, e
	}
	s.auditTransfer(principal, "push.commit", "ok", fmt.Sprintf("%s %d files %d bytes", id, len(rec.Manifest.Files), rec.Manifest.TotalBytes), "")
	return map[string]any{"transferId": id, "state": rec.State, "expiresAt": rec.ExpiresAt}, nil
}

// transferFinalize places a committed push under dest. The destination
// goes through the policy first (repos.allow, for the transfer surface),
// then resolves to a real directory with exec.ResolveDir, and the store
// verifies every sha256 before a file is renamed into place.
func (s *Server) transferFinalize(principal wire.Principal, id, dest string, overwrite bool) (any, *wire.Error) {
	if dest == "" {
		return nil, wire.Errf(wire.CodeInvalidParams, "dest", "dest is required")
	}
	rec, e := s.ownedTransfer(principal, id)
	if e != nil {
		return nil, e
	}
	plan := wire.Plan{Op: wire.OpTransferPush, Transfer: &wire.TransferPlan{Direction: wire.OpTransferPush, Dest: dest}}
	d := s.opt.Policy.Evaluate(principal, plan)
	if !d.Allowed {
		s.auditTransfer(principal, "push.finalize", "refused", id+": "+d.Detail, d.Rule)
		return nil, toWireError(d.Err(""))
	}
	real, err := s.destDir(dest)
	if err != nil {
		s.auditTransfer(principal, "push.finalize", "refused", id+": "+err.Error(), "repos.allow")
		return nil, policyDenied("repos.allow", err.Error())
	}
	sum, e := s.transfers().Materialize(id, real, overwrite)
	if e != nil {
		s.auditTransfer(principal, "push.finalize", "refused", fmt.Sprintf("%s: %s", id, e.Message), e.Data.Reason)
		return nil, e
	}
	s.auditTransfer(principal, "push.finalize", "ok", fmt.Sprintf("%s: %d files, %d bytes -> %s, manifest %s", id, sum.Files, sum.Bytes, dest, rec.Manifest.ManifestHash), "")
	return map[string]any{"transferId": id, "files": sum.Files, "bytes": sum.Bytes, "dest": dest}, nil
}

// destDir resolves a destination to its real directory. A home:// path is
// created when missing, but only after its deepest existing ancestor is
// resolved and found to be under the home: a symlink planted on the way
// would otherwise be followed by the MkdirAll. An absolute path must
// exist. exec.ResolveDir then checks the result as it checks a cwd.
func (s *Server) destDir(dest string) (string, error) {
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
		// #nosec G301 -- the destination is the user's own directory tree, created as any mkdir would.
		if err := os.MkdirAll(target, 0o755); err != nil {
			return "", err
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

// transferPullBegin serves files under the caller's allowed roots: each
// path resolves under cwd (home:// by default) through its symlinks, the
// policy accepts the home:// forms, and the store scans them into a
// manifest, refusing sensitive names and limits before anything is stored.
func (s *Server) transferPullBegin(principal wire.Principal, paths []string, cwd string) (any, *wire.Error) {
	if len(paths) == 0 {
		return nil, wire.Errf(wire.CodeInvalidParams, "paths", "paths is required")
	}
	if cwd == "" {
		cwd = "home://"
	}
	root, err := exec.ResolveDir(cwd)
	if err != nil {
		return nil, wire.Errf(wire.CodeInvalidParams, "cwd", "%v", err)
	}
	policyPaths, rels := make([]string, 0, len(paths)), make([]string, 0, len(paths))
	for _, p := range paths {
		real, rel, perr := resolveUnder(root, p)
		if perr != nil {
			s.auditTransfer(principal, "pull.begin", "refused", perr.Message, perr.Data.Rule)
			return nil, perr
		}
		policyPaths, rels = append(policyPaths, real), append(rels, filepath.ToSlash(rel))
	}
	// spell each file the way the policy does: home://<rel> under the home.
	for i := range policyPaths {
		spelled, err := policyCwd(policyPaths[i])
		if err != nil {
			return nil, s.internal(err)
		}
		policyPaths[i] = spelled
	}
	plan := wire.Plan{Op: wire.OpTransferPull, Transfer: &wire.TransferPlan{Direction: wire.OpTransferPull, Paths: policyPaths}}
	d := s.opt.Policy.Evaluate(principal, plan)
	if !d.Allowed {
		s.auditTransfer(principal, "pull.begin", "refused", d.Detail, d.Rule)
		return nil, toWireError(d.Err(""))
	}
	rec, e := s.transfers().BeginPull(principal.Subject, root, rels)
	if e != nil {
		s.auditTransfer(principal, "pull.begin", "refused", e.Message, e.Data.Rule)
		return nil, e
	}
	s.auditTransfer(principal, "pull.begin", "ok", fmt.Sprintf("%s %d files %d bytes, manifest %s", rec.TransferID, len(rec.Manifest.Files), rec.Manifest.TotalBytes, rec.Manifest.ManifestHash), "")
	return map[string]any{"transferId": rec.TransferID, "state": rec.State, "manifest": rec.Manifest, "expiresAt": rec.ExpiresAt}, nil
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
	outside := func(format string, args ...any) *wire.Error {
		e := policyDenied("repos.allow", fmt.Sprintf(format, args...))
		e.Data.Detail = e.Message
		return e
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
	if info, serr := os.Stat(real); serr != nil || info.IsDir() {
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

// handleChunkPut stores one chunk of a push: PUT /v1/transfers/{id}/chunks/{n}.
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
	if _, rpcErr = s.transfers().PutChunk(id, n, body, r.Header.Get(chunkHeader)); rpcErr != nil {
		if body.tooBig {
			rpcErr = wire.Errf(wire.CodeInvalidParams, "chunk_too_large", "a chunk is %d bytes at most", transfer.ChunkSize)
			s.writeTransferError(w, r, rpcErr)
			return
		}
		s.writeTransferError(w, r, rpcErr)
		return
	}
	w.WriteHeader(http.StatusNoContent)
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
	subject := transfer.SubjectChunk + strconv.Itoa(n)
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

// handleTransferFile serves one manifest file: GET /v1/transfers/{id}/file?path=&exp=&sig=.
func (s *Server) handleTransferFile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p := r.URL.Query().Get("path")
	if _, rpcErr := s.authorizeTransferRead(r, id, p); rpcErr != nil {
		s.writeTransferError(w, r, rpcErr)
		return
	}
	f, rc, e := s.transfers().OpenFile(id, p)
	if e != nil {
		s.writeTransferError(w, r, e)
		return
	}
	defer rc.Close() //nolint:errcheck // read-only
	s.serveBytes(w, "application/octet-stream", f.Size, rc)
}

// handleTransferBundle streams the manifest as a tar archive.
func (s *Server) handleTransferBundle(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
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
	return r.PathValue("id"), n, nil
}

// transferPrincipal resolves the caller, checks the transfer surface and
// then the transfer's ownership: a paired principal may touch only its own.
func (s *Server) transferPrincipal(r *http.Request, id string) (*transfer.Record, *wire.Error) {
	principal, ok, err := s.principal(r)
	if err != nil || !ok {
		return nil, wire.NewError(wire.CodePrincipalUnknown, "principal_unknown", "a principal is required")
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
			return nil, wire.NewError(wire.CodePolicyDenied, "url_signature", "bad signature: exp is not a unix time")
		}
		if err := transfer.Verify(transfer.URLKey(s.opt.Key), id, subject, exp, sig, s.opt.Now()); err != nil {
			return nil, wire.NewError(wire.CodePolicyDenied, "url_signature", err.Error())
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
	case "url_signature", "policy_denied":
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
