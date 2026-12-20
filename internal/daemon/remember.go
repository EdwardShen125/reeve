package daemon

import (
	"sync"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// rememberTTL is how long an allow-for-session decision stands. The
// daemon's process is the session — it has no way to see an orchestrator's
// — so the memory is bounded in time as well: a machine left on for a
// month does not carry a month of yeses.
const rememberTTL = 8 * time.Hour

// rememberCap bounds the memory in count; past it the oldest decision goes.
const rememberCap = 1000

// rememberKey is what an allow-for-session decision covers: the principal
// whose plan it was, the plan's hash (the whole command, cwd, env, stdin
// and timeout, PROTOCOL section 5) and the request's kind. Nothing wider:
// another spelling of the command, another directory, another principal,
// another daemon or another kind asks again. The memory is in process and
// never written down, so a restart forgets it.
type rememberKey struct {
	principal, hash, kind string
}

// memory is the daemon's allow-for-session memory.
type memory struct {
	mu      sync.Mutex
	entries map[rememberKey]time.Time
	order   []rememberKey
	now     func() time.Time
}

func newMemory(now func() time.Time) *memory {
	if now == nil {
		now = time.Now
	}
	return &memory{entries: map[rememberKey]time.Time{}, now: now}
}

// allow stands for the key until.
func (m *memory) allow(k rememberKey, until time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.entries[k]; !ok {
		m.order = append(m.order, k)
		for len(m.order) > rememberCap {
			delete(m.entries, m.order[0])
			m.order = m.order[1:]
		}
	}
	m.entries[k] = until
}

// holds is whether a decision for the key stands now; one that expired
// is dropped as it is found.
func (m *memory) holds(k rememberKey) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	until, ok := m.entries[k]
	if !ok {
		return false
	}
	if !m.now().Before(until) {
		delete(m.entries, k)
		for i, o := range m.order {
			if o == k {
				m.order = append(m.order[:i], m.order[i+1:]...)
				break
			}
		}
		return false
	}
	return true
}

// remember stands an allow-for-session decision behind the request the
// job just had decided: the plan it asked about, the principal whose plan
// it was, the request's kind. A decision on a plan the store no longer
// has remembers nothing.
func (s *Server) remember(j wire.Job, req wire.ApprovalRequest) {
	sp, ok, err := s.opt.Jobs.Plan(req.PlanID)
	if err != nil || !ok || sp.Plan.Hash == "" {
		return
	}
	s.remembered.allow(rememberKey{j.Principal, sp.Plan.Hash, req.Kind}, s.opt.Now().Add(rememberTTL))
}

// unrememberedKinds is the plan's approval kinds no standing decision
// answers; each one it does answer goes on the record as remembered.
func (s *Server) unrememberedKinds(j wire.Job, plan wire.Plan) []string {
	var ask []string
	for _, kind := range plan.ApprovalKinds {
		if s.remembered.holds(rememberKey{j.Principal, plan.Hash, kind}) {
			s.auditApproval(j, approvalRequest(kind, plan), "remembered")
			continue
		}
		ask = append(ask, kind)
	}
	return ask
}
