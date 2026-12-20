package daemon

import (
	"time"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// methodStop is reeve.stop: the owner asks the daemon to shut down as it
// does on SIGTERM (ARCHITECTURE section 6: jobs cancelled, the store
// flushed, exit within 10 s). The owner's on the faces the secret methods
// are (the control endpoint, or a paired node approved as one), never in
// hello's methods, method_not_found to anyone else, and not an idempotent
// method. The answer goes out first, then Options.Stop closes, the same
// channel a self-update's restart and a rollback close; a daemon under a
// service manager is back with the manager's next start (launchd,
// systemd, the Windows task's repetition). `reeve service
// install|uninstall` is the caller: a daemon already running, under an
// earlier definition or by hand, ends before the manager's start, so the
// two never race for the address.
const methodStop = "reeve.stop"

// stopResult is reeve.stop's answer: whether the daemon will stop (one
// given no Stop channel, a test's, goes on).
type stopResult struct {
	Stopping bool `json:"stopping"`
}

// handleStop is reeve.stop: the gate first, then the audit row, then the
// answer with the stop a moment behind it (rollbackGrace, as a rollback's,
// so the answer is on the wire before the shutdown path runs).
func (s *Server) handleStop(p wire.Principal) (any, *wire.Error) {
	if !p.Owner {
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q not found", methodStop)
	}
	if s.opt.Audit != nil {
		if _, err := s.opt.Audit.Append(audit.Row{Kind: "policy_mutation", Op: methodStop, Principal: p.Subject, OnBehalfOf: p.OnBehalfOf, Target: s.opt.Config.Node.Name, Outcome: "allowed", Detail: "the owner asked the daemon to stop"}); err != nil {
			s.opt.Log.Error("audit", "err", err)
		}
	}
	stopping := s.opt.Stop != nil
	if stopping {
		time.AfterFunc(rollbackGrace, s.RequestStop)
	}
	return stopResult{Stopping: stopping}, nil
}
