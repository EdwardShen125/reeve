package daemon

import (
	"context"
	"crypto/tls"
	"errors"
	"maps"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/secrets"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// reeve.doctor (PROTOCOL section 8.7) turns what this node knows of itself
// into findings, each with the exact fix: an agent missing (the vendor's
// installer for the platform, and reeve setup), an agent that needs a
// login (the vendor's login command), a profile whose endpoint does not
// answer, plaintext on a non-loopback listen, a named secret not set. It
// reads the registry's Detect for each agent, the profiles (the file's and
// the overlay's) and the config, and spends no quota: the vendor CLIs it
// runs are their version and login-status commands, and the network is
// touched with a TCP (and, for https, TLS) dial only. A model is never
// called.
//
// The result is sorted by subject, so a client can diff two runs.

const (
	// methodDoctor is the RPC's name.
	methodDoctor = "reeve.doctor"
	// endpointTimeout bounds each dial.
	endpointTimeout = 3 * time.Second
	// doctorBudget bounds the whole pass: every Detect and every dial
	// must answer within it, whatever the caller's own timeout.
	doctorBudget = 20 * time.Second

	// Finding states.
	stateMissing             = "missing"
	stateAuthExpired         = "auth-expired"
	stateEndpointUnreachable = "endpoint-unreachable"
	statePlaintext           = "plaintext"
	stateSecretMissing       = "secret-missing"
	stateEmpty               = "empty"

	// subjectRepos is the exec roots' subject: with none allowed, every
	// exec plan (an installer's included) is refused.
	subjectRepos = "policy.repos.allow"

	// subjectNetwork is the network finding's subject; the fix is the key
	// to set (network.tls: auto).
	subjectNetwork = "network.tls"
)

// Finding is one thing wrong on this node and its fix.
type Finding struct {
	Subject string `json:"subject"`
	State   string `json:"state"`
	Fix     string `json:"fix,omitempty"`
}

// DoctorResult is reeve.doctor's answer.
type DoctorResult struct {
	Findings []Finding `json:"findings"`
}

// loginFix is the fix for an agent that needs a login: the vendor's own
// command, and the reeve command that runs it as a job.
func loginFix(agent string) string {
	switch agent {
	case agentCodex:
		return "codex login --device-auth, or: reeve agent login codex"
	case agentClaude:
		return "claude auth login on this machine if it has a browser; else claude setup-token on a machine with a browser, then CLAUDE_CODE_OAUTH_TOKEN_FROM in a profile's claude.env (reeve secret set); reeve agent login claude says why it cannot run here"
	}
	return "reeve agent login " + agent
}

// doctor is reeve.doctor: the target, then the findings in the order the
// section names: agents, profile endpoints, the network, secrets; the list
// is sorted by subject before it is answered. The probes run under their
// own budget, not the request's: a caller that hangs up must not turn
// every endpoint into a finding.
func (s *Server) doctor(ctx context.Context, target string) (DoctorResult, *wire.Error) {
	if e := s.profileTarget(target); e != nil {
		return DoctorResult{}, e
	}
	ctx, cancel := context.WithTimeout(ctx, doctorBudget)
	defer cancel()
	var out []Finding
	out = append(out, s.agentFindings(ctx)...)
	out = append(out, s.profileFindings(ctx)...)
	if f, ok := s.networkFinding(); ok {
		out = append(out, f)
	}
	if f, ok := s.reposFinding(); ok {
		out = append(out, f)
	}
	out = append(out, s.secretFindings()...)
	slices.SortFunc(out, func(a, b Finding) int {
		return strings.Compare(a.Subject+"\x00"+a.State+"\x00"+a.Fix, b.Subject+"\x00"+b.State+"\x00"+b.Fix)
	})
	if out == nil {
		out = []Finding{}
	}
	return DoctorResult{Findings: out}, nil
}

// agentFindings asks every adapter the registry holds: one not installed
// is missing, one installed and not logged in needs a login. An adapter
// that could not be asked leaves its card entry to speak: expired on the
// card is a finding, as a delegate reads it.
func (s *Server) agentFindings(ctx context.Context) []Finding {
	var out []Finding
	known := map[string]bool{}
	if s.opt.Agents != nil {
		for _, name := range s.opt.Agents.Names() {
			known[name] = true
			st, ok := s.detectStatus(ctx, name)
			if !ok {
				continue
			}
			if !st.Installed {
				if fix := installFix(name); fix != "" {
					out = append(out, Finding{Subject: "agent." + name, State: stateMissing, Fix: fix})
				} else {
					out = append(out, Finding{Subject: "agent." + name, State: stateMissing, Fix: "reeve knows no official installer for " + name + "; install it by the vendor's own instructions"})
				}
				continue
			}
			if needsLogin(st.Auth) {
				out = append(out, Finding{Subject: "agent." + name, State: stateAuthExpired, Fix: loginFix(name)})
			}
		}
	}
	for _, a := range s.Card().Agents {
		if !known[a.Name] && needsLogin(a.Auth) {
			out = append(out, Finding{Subject: "agent." + a.Name, State: stateAuthExpired, Fix: loginFix(a.Name)})
		}
	}
	return out
}

// detectStatus is the adapter's Detect, bounded by detectTimeout; ok is
// false when it could not be asked.
func (s *Server) detectStatus(ctx context.Context, name string) (agents.Status, bool) {
	if s.opt.Agents == nil {
		return agents.Status{}, false
	}
	adapter := s.opt.Agents.Get(name)
	if adapter == nil {
		return agents.Status{}, false
	}
	dctx, cancel := context.WithTimeout(ctx, detectTimeout)
	defer cancel()
	st, err := adapter.Detect(dctx)
	if err != nil {
		s.opt.Log.Warn("agent detect", "agent", name, "err", err.Error())
		return agents.Status{}, false
	}
	return st, true
}

// needsLogin reports whether an auth state, in the adapters' or the card's
// vocabulary, means the agent is installed and not logged in.
func needsLogin(auth string) bool {
	return auth == agents.AuthLoginRequired || auth == card.AuthExpired
}

// profileFindings dials every profile's endpoint concurrently, so the
// whole pass is bounded by one timeout: a codex provider's base_url, a
// claude ANTHROPIC_BASE_URL. A profile with an endpoint that does not
// answer is one finding naming each host:port.
func (s *Server) profileFindings(ctx context.Context) []Finding {
	profiles := s.Profiles()
	type unreachable struct{ name, host, why string }
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		seen []unreachable
	)
	for name := range profiles {
		for _, raw := range profileEndpoints(profiles[name]) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				host, err := reachable(ctx, raw)
				if err != nil {
					mu.Lock()
					seen = append(seen, unreachable{name: name, host: host, why: err.Error()})
					mu.Unlock()
				}
			}()
		}
	}
	wg.Wait()
	byProfile := map[string][]unreachable{}
	for _, u := range seen {
		byProfile[u.name] = append(byProfile[u.name], u)
	}
	var out []Finding
	for _, name := range slices.Sorted(maps.Keys(byProfile)) {
		var hosts []string
		for _, u := range byProfile[name] {
			hosts = append(hosts, u.host+" does not answer: "+u.why)
		}
		slices.Sort(hosts)
		out = append(out, Finding{Subject: "profile." + name, State: stateEndpointUnreachable, Fix: strings.Join(hosts, "; ")})
	}
	return out
}

// profileEndpoints is a profile's endpoints: the codex provider's base_url
// and the claude ANTHROPIC_BASE_URL, in that order, each once.
func profileEndpoints(p config.Profile) []string {
	var out []string
	if p.Codex != nil && p.Codex.Provider != nil && p.Codex.Provider.BaseURL != "" {
		out = append(out, p.Codex.Provider.BaseURL)
	}
	if p.Claude != nil && p.Claude.Env["ANTHROPIC_BASE_URL"] != "" {
		out = append(out, p.Claude.Env["ANTHROPIC_BASE_URL"])
	}
	return out
}

// reachable dials the endpoint's host:port, with a TLS handshake for an
// https URL, within endpointTimeout. It answers the host:port it tried and
// why the endpoint did not answer; err is nil when it did. The default
// ports are 443 for https and 80 for http.
func reachable(ctx context.Context, raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return raw, errors.New("not a URL with a host")
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	address := net.JoinHostPort(u.Hostname(), port)
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return address, err
	}
	defer func() { _ = conn.Close() }()
	if u.Scheme != "https" {
		return address, nil
	}
	// The dial asks whether the endpoint answers, not whether its
	// certificate chains to a root this node trusts: an internal gateway
	// with its own CA is reachable, and nothing is sent over this
	// connection but the handshake.
	tconn := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}) // #nosec G402 -- a reachability probe; no data crosses this connection
	hctx, cancel := context.WithTimeout(ctx, endpointTimeout)
	defer cancel()
	return address, tconn.HandshakeContext(hctx)
}

// reposFinding is the empty-roots finding: a file that allows no root
// refuses every exec plan, an installer's too, with a rule name that
// does not say so; the fix is the key and the widest value.
func (s *Server) reposFinding() (Finding, bool) {
	if s.opt.Config == nil || len(s.opt.Config.Policy.Repos.Allow) > 0 {
		return Finding{}, false
	}
	return Finding{
		Subject: subjectRepos, State: stateEmpty,
		Fix: "repos: { allow: [home://] } in reeve.yaml, or a narrower root: with none, every exec plan is refused as not an allowed root",
	}, true
}

// networkFinding is the plaintext finding: a listen address that is not a
// loopback literal, with network.tls off and network.trusted false. The
// fix names the key as the config spells it.
func (s *Server) networkFinding() (Finding, bool) {
	n := s.opt.Config.Network
	if n.TLS != config.TLSOff || n.Trusted || loopbackListen(s.opt.Config.Listen) {
		return Finding{}, false
	}
	return Finding{Subject: subjectNetwork, State: statePlaintext, Fix: "network.tls: auto (the listener is not loopback and speaks plaintext; or network.trusted: true on a network that already encrypts)"}, true
}

// loopbackListen reports whether the listen address is a loopback IP
// literal, the daemon's own rule for where plaintext may be spoken.
func loopbackListen(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// secretFindings names every secret a profile names that this target does
// not hold, one finding per secret: the fix is the command that sets it,
// by name. A value is never read into the answer.
func (s *Server) secretFindings() []Finding {
	var out []Finding
	profiles := s.Profiles()
	for _, name := range slices.Sorted(maps.Keys(profiles)) {
		for _, secret := range profileSecrets(profiles[name]) {
			if !s.holdsSecret(secret) {
				out = append(out, Finding{Subject: "profile." + name, State: stateSecretMissing, Fix: "reeve secret set " + secret})
			}
		}
	}
	return out
}

// profileSecrets is a profile's named secrets: the codex provider's
// env_key and every claude env `NAME_FROM` value, sorted, each once.
func profileSecrets(p config.Profile) []string {
	var out []string
	if p.Codex != nil && p.Codex.Provider != nil && p.Codex.Provider.EnvKey != "" {
		out = append(out, p.Codex.Provider.EnvKey)
	}
	if p.Claude != nil {
		for k, v := range p.Claude.Env {
			if strings.HasSuffix(strings.ToUpper(k), "_FROM") && v != "" {
				out = append(out, v)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// holdsSecret reports whether the target holds a value for the name. A
// daemon with no store holds none; a secret that cannot be read is not
// reported as missing (the fix would be another one), only logged, by name.
func (s *Server) holdsSecret(name string) bool {
	if s.opt.Secrets == nil {
		return false
	}
	v, err := s.opt.Secrets.Get(name)
	switch {
	case errors.Is(err, secrets.ErrNoSuchSecret), err == nil && v == "":
		return false
	case err != nil:
		s.opt.Log.Warn("secret", "name", name, "err", err.Error())
		return true
	}
	return true
}

// assistMethods are the setup, doctor and login methods (PROTOCOL section
// 8.7). doctor is answered by every daemon: it needs a card, a config and
// a registry, nothing more. setup.prepare and agent.login are jobs and go
// with the job store, like exec.*.
var assistMethods = []string{methodDoctor, methodSetupPrepare, methodAgentLogin}

// isAssistMethod reports whether the method is one of section 8.7's.
func isAssistMethod(method string) bool { return slices.Contains(assistMethods, method) }

// handleAssistMethod is the three methods' dispatch, after the principal
// was resolved: doctor for anyone resolved, as describe is; the other two
// gate inside. Without a job store they answer method_not_found themselves.
func (s *Server) handleAssistMethod(ctx context.Context, req *wire.Request, principal wire.Principal) (any, *wire.Error) {
	var p struct {
		Target string `json:"target"`
		Agent  string `json:"agent"`
	}
	if e := wire.DecodeParams(req, &p); e != nil {
		return nil, e
	}
	switch req.Method {
	case methodDoctor:
		return s.doctor(ctx, p.Target)
	case methodSetupPrepare:
		return s.setupPrepare(principal, p.Target, p.Agent)
	case methodAgentLogin:
		return s.agentLogin(principal, p.Target, p.Agent)
	}
	return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q not found", req.Method)
}
