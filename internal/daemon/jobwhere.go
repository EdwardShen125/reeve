package daemon

import "github.com/EdwardShen125/reeve/internal/wire"

// handleJobWhere serves reeve.jobs.track and reeve.jobs.where (PROTOCOL
// section 7): the owner's record of which node runs a job this machine's
// proxy started elsewhere, so a proxy that restarted — or the CLI's
// reeve job — follows the job by its id alone. Both are the owner's,
// never advertised, and need a job store.
func (s *Server) handleJobWhere(req *wire.Request, principal wire.Principal) (any, *wire.Error) {
	return nil, wire.NewError(wire.CodeInternalError, "internal_error", "the job-to-node record is not implemented")
}
