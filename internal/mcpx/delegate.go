package mcpx

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/transferclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

var _ mcpface.DelegateBackend = (*Backend)(nil)

// bundleTempRoot is where Delegate builds a repository's bundle: empty
// is the system's temp area. The directory is removed once the push is
// done, so nothing large is left behind.
var bundleTempRoot string

// Delegate is reeve.delegate (PROTOCOL section 8.2): one call to the
// daemon of the node the target names, resolved as Exec resolves it; for
// another node's daemon the job is local, so the target is not sent, and
// only the non-empty fields cross, as Exec sends its params. There is no
// approval up front: the Job comes back as the daemon answered it, and is
// remembered with its node so job_events and approve follow it there. The
// agent's own permission requests surface on the job later.
//
// A repository with sync wip or head travels as a bundle (PROTOCOL
// section 8.3), built on this machine: the repository is resolved as Exec
// resolves a cwd, bundled (transferclient.Bundle: HEAD, plus the dirty
// tree as a WIP commit for wip), pushed to the node that runs the job
// with the push tool's path, and the delegate carries the push's txId as
// bundleTx and the commit the agent's work is diffed against as
// baseCommit. The repository then matters on the target only for the
// worktree's name; with sync none or empty it is the target's own, read
// there, and sent as spelled. A bundleTx or baseCommit a client sends
// never reaches the daemon: only reeve's own push can name a bundle.
func (b *Backend) Delegate(ctx context.Context, _ wire.Principal, req mcpface.DelegateRequest) (wire.Job, error) {
	c, nodeID, err := b.transferTarget(ctx, req.Target)
	if err != nil {
		return wire.Job{}, err
	}
	target := req.Target
	if c != b.client {
		target = ""
	}
	var bundleTx, base string
	if req.Repo != "" && (req.Sync == "wip" || req.Sync == "head") {
		if bundleTx, base, err = b.pushBundle(ctx, c, req.Repo, req.Sync); err != nil {
			return wire.Job{}, err
		}
	}
	var job wire.Job
	if err := b.callOn(ctx, c, "reeve.delegate", struct {
		Target     string `json:"target,omitempty"`
		Task       string `json:"task"`
		Agent      string `json:"agent,omitempty"`
		Profile    string `json:"profile,omitempty"`
		Repo       string `json:"repo,omitempty"`
		Sync       string `json:"sync,omitempty"`
		SessionID  string `json:"sessionId,omitempty"`
		TimeoutSec int    `json:"timeoutSec,omitempty"`
		BundleTx   string `json:"bundleTx,omitempty"`
		BaseCommit string `json:"baseCommit,omitempty"`
	}{target, req.Task, req.Agent, req.Profile, req.Repo, req.Sync, req.SessionID, req.TimeoutSec, bundleTx, base}, &job); err != nil {
		return wire.Job{}, err
	}
	b.remember(ctx, job.JobID, c, nodeID)
	return job, nil
}

// pushBundle bundles the repository repo (as the caller spelled it,
// resolved as Exec resolves a cwd) for sync and pushes the bundle's
// directory to the daemon c reaches, over the push tool's path: the
// answer is the transfer's id and the commit the agent's work is diffed
// against. The temporary directory is removed as soon as the push is
// done, on every path out. A repo that is not a repository here is
// invalid_params repo; a push that needs a confirmation is
// policy_denied transfer.confirm_bytes, since the bundle is too large to
// send unconfirmed and no job can name a transfer the client would have
// to confirm with the push tool; a daemon's own error passes through as
// the push tool answers it.
func (b *Backend) pushBundle(ctx context.Context, c *rpcclient.Client, repo, sync string) (tx, base string, err error) {
	dir, err := exec.ResolveDir(repo)
	if err != nil {
		return "", "", notRepoError(repo, err)
	}
	tmp, err := os.MkdirTemp(bundleTempRoot, "reeve-bundle-")
	if err != nil {
		return "", "", wire.Errf(wire.CodeInternalError, "internal_error", "the bundle's temporary directory under %s: %v", bundleTempRoot, err)
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	path, base, err := transferclient.Bundle(ctx, dir, sync, tmp)
	if err != nil {
		switch {
		case errors.Is(err, transferclient.ErrNotRepo):
			return "", "", notRepoError(repo, err)
		case errors.Is(err, transferclient.ErrNoHead):
			return "", "", wire.Errf(wire.CodeInvalidParams, "repo", "%s has no commit to bundle", repo)
		}
		b.log.Error("delegate", "repo", dir, "err", err.Error())
		return "", "", wire.Errf(wire.CodeInternalError, "internal_error", "the bundle of %s: %v", repo, err)
	}
	res, err := transferclient.New(c).Push(ctx, filepath.Dir(path), nil, "", "")
	// The bundle may be large: it is gone the moment the push is over,
	// whatever it answered.
	_ = os.Remove(path)
	if err != nil {
		return "", "", b.daemonError(c, err)
	}
	if res.NeedsConfirm {
		return "", "", wire.Errf(wire.CodePolicyDenied, "transfer.confirm_bytes", "%s is too large to send unconfirmed: its bundle is %d bytes, over the size a delegate sends without a confirmation, so no job was started and the push %s was discarded; raise policy.transfer.confirmBytes in the target's reeve.yaml for a repository this size, or delegate from a smaller checkout", repo, res.TotalBytes, res.TxID)
	}
	return res.TxID, base, nil
}

// notRepoError is repo refused as a repository on this machine.
func notRepoError(repo string, err error) error {
	return wire.Errf(wire.CodeInvalidParams, "repo", "%s is not a git repository: %v", repo, err)
}
