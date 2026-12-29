package mcpx

import (
	"context"
	"encoding/hex"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/transferclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// The transfer tools (PROTOCOL section 8.3) over the same daemon as the
// rest: push and pull run here, since the tree to send and the disk to
// write are the proxy's, over a transferclient for the node the target
// names; fetch is one RPC to that node, answered by a job like exec.

var _ mcpface.TransferBackend = (*Backend)(nil)

// transferTarget is the client of the node a transfer tool's target
// names and that node's id (empty for this node), resolved as Exec
// resolves it: this node for an empty target or one naming it, another
// node through Remote, where for its daemon the transfer is local. A
// submit remembers the job with the id, which is what the local daemon
// is told.
func (b *Backend) transferTarget(ctx context.Context, target string) (*rpcclient.Client, string, error) {
	c := b.client
	if target == "" {
		return c, "", nil
	}
	self, err := b.node(ctx)
	if err != nil {
		return nil, "", err
	}
	if isNode(self, target) {
		return c, "", nil
	}
	return b.remote.Client(ctx, target)
}

// daemonError is callOn's error mapping for the calls a transferclient
// makes itself: the daemon's *wire.Error as it is, nothing answering as
// daemon_unreachable naming the endpoint, anything else internal_error
// with the cause in the log only.
func (b *Backend) daemonError(c *rpcclient.Client, err error) *wire.Error {
	var we *wire.Error
	if errors.As(err, &we) {
		return we
	}
	var de *rpcclient.DialError
	if errors.As(err, &de) {
		home := b.home
		if c != b.client {
			home = de.Target
		}
		return wire.Errf(wire.CodeTargetUnavailable, "daemon_unreachable", "no daemon is serving %s (is `reeve serve` running?): %v", home, de.Err)
	}
	b.log.Error("transfer", "target", c.Target(), "err", err.Error())
	return wire.NewError(wire.CodeInternalError, "internal_error", "the call to the daemon failed")
}

// Push is the push tool: the tree at req.Src to the node the target
// names, in one or two steps as the answer's needsConfirm says.
func (b *Backend) Push(ctx context.Context, _ wire.Principal, req mcpface.PushRequest) (mcpface.PushResult, error) {
	c, _, err := b.transferTarget(ctx, req.Target)
	if err != nil {
		return mcpface.PushResult{}, err
	}
	res, err := transferclient.New(c).Push(ctx, req.Src, req.Ignore, req.TxID, req.ConfirmHash)
	if err != nil {
		return mcpface.PushResult{}, b.daemonError(c, err)
	}
	return res, nil
}

// Pull is the pull tool: the artifacts of req.JobID the glob names, or
// the paths under req.Cwd on the target, written under req.Dest on this
// machine, each verified first; or, with req.TxID alone, the state of a
// pull asked for before. The download is the proxy's: it runs on its own
// goroutine past the call that asked for it, and the call waits
// req.WaitSec for the end (0: until the manifest is known) before it
// answers done, failed, or downloading with the txId to ask again by.
func (b *Backend) Pull(ctx context.Context, _ wire.Principal, req mcpface.PullRequest) (mcpface.PullResult, error) {
	// An omitted waitSec is the default; an explicit 0 asks for the
	// manifest only.
	wait := time.Duration(mcpface.DefaultPullWaitSec) * time.Second
	if req.WaitSec != nil {
		wait = time.Duration(*req.WaitSec) * time.Second
	}
	if req.TxID != "" {
		return b.pullState(ctx, req.TxID, wait)
	}
	c, _, err := b.transferTarget(ctx, req.Target)
	if err != nil {
		return mcpface.PullResult{}, err
	}
	tc := transferclient.New(c)
	// The download outlives the call: the agent's call ending does not
	// cut it, while the principal's values and the progress reporter
	// stay on the context it reports on.
	work := context.WithoutCancel(ctx)
	e := b.pullsOf().start(c, work)
	tc.Manifest = e.remember
	tc.Progress = e.tick
	src := transferclient.PullSource{JobID: req.JobID, Glob: req.Glob, Paths: req.Paths, Cwd: req.Cwd}
	go func() {
		res, err := tc.Pull(work, src, req.Dest)
		e.end(res, err)
	}()
	if wait == 0 {
		// The manifest is what the caller asked for: the answer comes
		// once the target named the txId, or the pull ended, within ten
		// seconds either way.
		e.waitFor(ctx, pullKnownWait, true)
		return b.pullResult(e), nil
	}
	e.waitFor(ctx, wait, false)
	return b.pullResult(e), nil
}

// pullState answers the state of the pull txID names, after waiting up
// to wait for its end. A txId this proxy does not hold is the caller's
// slip, and the way out is to pull again: a partial download resumes.
func (b *Backend) pullState(ctx context.Context, txID string, wait time.Duration) (mcpface.PullResult, error) {
	e := b.pullsOf().get(txID)
	if e == nil {
		return mcpface.PullResult{}, wire.Errf(wire.CodeInvalidParams, "txId", "no pull %s on this proxy; pull again by job or paths: a partial download resumes", txID)
	}
	e.waitFor(ctx, wait, false)
	return b.pullResult(e), nil
}

// pullResult is the pull's state as the tool answers it: done once every
// file landed verified, failed with the error that ended it as the
// daemon said it, downloading with the bytes so far while the pull goes
// on. The bytes are the face's to count from the files.
func (b *Backend) pullResult(e *pull) mcpface.PullResult {
	txID, snapshot, files, err, ended := e.snapshot()
	if files == nil {
		files = []mcpface.PullFile{}
	}
	if !ended {
		return mcpface.PullResult{Status: mcpface.PullDownloading, TxID: txID, Snapshot: snapshot, Files: files}
	}
	if err != nil {
		return mcpface.PullResult{Status: mcpface.PullFailed, TxID: txID, Snapshot: snapshot, Files: files, Error: b.daemonError(e.client, err)}
	}
	for i := range files {
		files[i].Downloaded = files[i].Size
	}
	return mcpface.PullResult{Status: mcpface.PullDone, TxID: txID, Snapshot: snapshot, Files: files}
}

// Fetch is the fetch tool (PROTOCOL section 7): the node itself
// downloads the url to dest, verifying the sha256 before the job
// starts. The input is checked here, so nothing reaches the node for a
// request it would only refuse. The job is remembered with its node as
// Exec remembers it, and a job waiting for a decision answers the
// request nobody has decided.
func (b *Backend) Fetch(ctx context.Context, _ wire.Principal, req mcpface.FetchRequest) (mcpface.ExecResult, error) {
	u, err := url.Parse(req.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return mcpface.ExecResult{}, wire.Errf(wire.CodeInvalidParams, "url", "%q is not an http or https url", req.URL)
	}
	if req.Dest == "" {
		return mcpface.ExecResult{}, wire.NewError(wire.CodeInvalidParams, "dest", "dest is where the download lands on the target")
	}
	sum, _ := strings.CutPrefix(req.SHA256, "sha256:")
	if raw, err := hex.DecodeString(sum); err != nil || len(raw) != 32 {
		return mcpface.ExecResult{}, wire.Errf(wire.CodeInvalidParams, "sha256", "%q is not a sha256 (sha256:<hex> or 64 hex digits)", req.SHA256)
	}
	c, nodeID, err := b.transferTarget(ctx, req.Target)
	if err != nil {
		return mcpface.ExecResult{}, err
	}
	var job wire.Job
	if err := b.callOn(ctx, c, "reeve.transfer.fetch", struct {
		URL    string `json:"url"`
		Dest   string `json:"dest"`
		SHA256 string `json:"sha256"`
	}{req.URL, req.Dest, req.SHA256}, &job); err != nil {
		return mcpface.ExecResult{}, err
	}
	b.remember(ctx, job.JobID, c, nodeID)
	// A job already paused has its request looked up at once; one still
	// submitted may be about to pause, so it is awaited as Exec awaits a
	// plan that needs approval, and the job as last read is the answer.
	// A job that went terminal on the way has no request to show.
	switch job.State {
	case wire.JobAuthRequired, wire.JobInputRequired:
		return mcpface.ExecResult{Job: &job, Approval: b.pendingRequest(ctx, job.JobID)}, nil
	case wire.JobSubmitted:
		job = b.awaitPause(ctx, job.JobID, job)
		if job.State == wire.JobAuthRequired || job.State == wire.JobInputRequired {
			return mcpface.ExecResult{Job: &job, Approval: b.pendingRequest(ctx, job.JobID)}, nil
		}
	}
	return mcpface.ExecResult{Job: &job}, nil
}
