package daemon

import (
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// The owner's job-to-node record (PROTOCOL section 7): track writes it
// after a remote submit, where reads it back. The dispatcher routes both
// here by name before the job-store branch.
const (
	methodJobsTrack = "reeve.jobs.track"
	methodJobsWhere = "reeve.jobs.where"
)

// whereResult is reeve.jobs.where's answer: local is true, and nodeId and
// target empty, for a job this daemon runs; false, with the node and the
// target as tracked, for one the proxy started elsewhere; false with both
// empty for a job nobody recorded, which the proxy reads as local.
type whereResult struct {
	Local  bool   `json:"local"`
	NodeID string `json:"nodeId"`
	Target string `json:"target"`
}

// handleJobWhere serves reeve.jobs.track and reeve.jobs.where (PROTOCOL
// section 7): the owner's record of which node runs a job this machine's
// proxy started elsewhere, so a proxy that restarted — or the CLI's
// reeve job — follows the job by its id alone. The proxy's own memory of
// it dies with the proxy; the store keeps it.
//
// Both are the owner's (the control endpoint, or a paired node approved
// as an owner). Anyone else gets method_not_found, worded as for a method
// that does not exist, since the two are never advertised (not in
// execMethods) and a peer has no business learning where the owner's jobs
// run. Neither takes an Idempotency-Key (not in idempotentMethods): a
// repeated track writes the same record, and where only reads. Neither
// writes an audit row: track is the owner's bookkeeping of a job another
// daemon runs, not a policy decision of this one — that daemon audited
// the run. Without a store there is nothing to keep the record in, and
// both answer method_not_found themselves, as the lease and assist
// methods do.
func (s *Server) handleJobWhere(req *wire.Request, principal wire.Principal) (any, *wire.Error) {
	notFound := wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q not found", req.Method)
	if !principal.Owner || s.opt.Jobs == nil {
		return nil, notFound
	}
	switch req.Method {
	case methodJobsTrack:
		var p struct {
			JobID  string `json:"jobId"`
			NodeID string `json:"nodeId"`
			Target string `json:"target"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		if p.JobID == "" {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "jobId is required")
		}
		if p.NodeID == "" {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "nodeId is required")
		}
		// A job this daemon runs is never recorded as remote: the jobs
		// bucket is its record, and where would otherwise send the
		// proxy to another node for a job that is here. The proxy that
		// tracks a job it just submitted elsewhere has nothing here
		// under that id, so the check costs it one read.
		if _, here, err := s.opt.Jobs.Job(p.JobID); err != nil {
			return nil, s.internal(err)
		} else if here {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "job %q runs here: nothing to track; read it from this daemon (`reeve jobs`, or `reeve job %s`)", p.JobID, p.JobID)
		}
		r := jobs.RemoteJob{JobID: p.JobID, NodeID: p.NodeID, Target: p.Target, TrackedAt: s.opt.Now().UTC()}
		if err := s.opt.Jobs.PutRemoteJob(r); err != nil {
			return nil, s.internal(err)
		}
		return map[string]any{}, nil
	case methodJobsWhere:
		var p struct {
			JobID string `json:"jobId"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		if p.JobID == "" {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "jobId is required")
		}
		// The jobs bucket first: a job that runs here is local whatever
		// a record may say, and only a job that is not here is looked
		// up in the remote one.
		if _, here, err := s.opt.Jobs.Job(p.JobID); err != nil {
			return nil, s.internal(err)
		} else if here {
			return whereResult{Local: true}, nil
		}
		r, ok, err := s.opt.Jobs.RemoteJob(p.JobID)
		if err != nil {
			return nil, s.internal(err)
		}
		if !ok {
			// Nobody recorded it: the proxy reads this as local, as it
			// did before any record existed.
			return whereResult{}, nil
		}
		return whereResult{Local: false, NodeID: r.NodeID, Target: r.Target}, nil
	}
	return nil, notFound
}
