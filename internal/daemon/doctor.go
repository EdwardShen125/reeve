package daemon

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/secrets"
	"github.com/EdwardShen125/reeve/internal/service"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// reeve.doctor (PROTOCOL section 8.7) turns what this node knows of itself
// into findings, each with the exact fix: an agent missing (the vendor's
// installer for the platform, and reeve setup), an agent that needs a
// login (the vendor's login command), a profile whose endpoint does not
// answer, plaintext on a non-loopback listen, a named secret not set, a
// newer reeve release published (reeve upgrade, 8.9). It reads the
// registry's Detect for each agent, the profiles (the file's and the
// overlay's) and the config, and spends no quota: the vendor CLIs it runs
// are their version and login-status commands, the network is touched
// with a TCP (and, for https, TLS) dial only, and the release check fetches
// the signed manifest alone. A model is never called.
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
	stateUnsupported         = "unsupported"
	stateUnverified          = "unverified"
	stateEndpointUnreachable = "endpoint-unreachable"
	statePlaintext           = "plaintext"
	stateSecretMissing       = "secret-missing"
	stateConfigRefused       = "config-refused"
	stateNarrow              = "narrow"
	stateEmpty               = "empty"
	stateOutdated            = "outdated"
	// stateUnknown is a finding the daemon cannot check and does not
	// guess at: the Windows firewall, which it does not read.
	stateUnknown = "unknown"

	// subjectRepos is the exec roots' subject: with none allowed, every
	// exec plan is refused; with the home left out, an exec that names no
	// cwd is. (An installer's plan is not asked for a root.)
	subjectRepos = "policy.repos.allow"
	// subjectDelegate is the delegate fence: a list that names no agent
	// this node has closes delegate where nothing else says why.
	subjectDelegate = "policy.delegate.allow"

	// subjectNetwork is the network finding's subject; the fix is the key
	// to set (network.tls: auto).
	subjectNetwork = "network.tls"

	// subjectFirewall is the Windows firewall finding's subject
	// (ARCHITECTURE, the platform limits row): the allow rule the
	// listener needs, which needs an administrator.
	subjectFirewall = "firewall"

	// subjectReeve is the release finding's subject (PROTOCOL section
	// 8.9): the reeve this daemon runs, when a newer release is published.
	subjectReeve = "reeve"
)

// releaseCheckTimeout bounds doctor's release check: the manifest and its
// signature are a few KiB, and an update server that does not answer
// within it is not a finding about this machine. A var for the tests.
var releaseCheckTimeout = 3 * time.Second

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
		return "codex login --device-auth, or: reeve agent login codex; with an API key instead of a ChatGPT login, reeve secret set OPENAI_API_KEY, or OPENAI_API_KEY in the daemon's environment"
	case agentClaude:
		return "claude auth login on this machine if it has a browser; else claude setup-token on a machine with a browser, then reeve secret set CLAUDE_CODE_OAUTH_TOKEN (or CLAUDE_CODE_OAUTH_TOKEN_FROM in a profile's claude.env); or, for an API key or a gateway, reeve secret set ANTHROPIC_API_KEY, or ANTHROPIC_AUTH_TOKEN with ANTHROPIC_BASE_URL in a profile's claude.env; reeve agent login claude says why it cannot run here"
	}
	return "reeve agent login " + agent
}

// doctor is reeve.doctor: the target, then the findings in the order the
// section names: agents, profile endpoints, the network, secrets, the
// release; the list is sorted by subject before it is answered. The probes
// run under their own budget, not the request's: a caller that hangs up
// must not turn every endpoint into a finding.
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
	if f, ok := s.firewallFinding(); ok {
		out = append(out, f)
	}
	if f, ok := s.reposFinding(); ok {
		out = append(out, f)
	}
	if f, ok := s.delegateFinding(); ok {
		out = append(out, f)
	}
	out = append(out, s.secretFindings()...)
	if f, ok := s.upgradeFinding(ctx); ok {
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b Finding) int {
		return strings.Compare(a.Subject+"\x00"+a.State+"\x00"+a.Fix, b.Subject+"\x00"+b.State+"\x00"+b.Fix)
	})
	if out == nil {
		out = []Finding{}
	}
	return DoctorResult{Findings: out}, nil
}

// agentFindings asks every adapter the registry holds: one not installed
// is missing, one installed whose provider's key the environment does not
// have needs the key, one not logged in needs a login, one whose own
// configuration its vendor refuses is said so in the vendor's words. An
// adapter that could not be asked leaves its card entry to speak: expired
// on the card is a finding, as a delegate reads it.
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
				if st.Version != "" {
					// The binary is there; its version is the reason, and
					// the adapter's own words are the fix, the vendor's
					// installer after them (it upgrades too). Never
					// "missing": that would send the owner to install what
					// is installed.
					fix := st.Detail
					if inst := installFix(name); inst != "" {
						fix += " — " + inst
					}
					out = append(out, Finding{Subject: "agent." + name, State: stateUnsupported, Fix: fix})
					continue
				}
				if fix := installFix(name); fix != "" {
					out = append(out, Finding{Subject: "agent." + name, State: stateMissing, Fix: fix})
				} else {
					out = append(out, Finding{Subject: "agent." + name, State: stateMissing, Fix: "reeve knows no official installer for " + name + "; install it by the vendor's own instructions"})
				}
				continue
			}
			if st.Note != "" {
				// Newer than the adapter verified: nothing stops, and the
				// owner sees the caveat with the reason it is safe.
				out = append(out, Finding{Subject: "agent." + name, State: stateUnverified, Fix: st.Note})
			}
			switch {
			case st.Auth == agents.AuthConfigRefused:
				// The vendor refuses the node's own configuration, so a
				// delegate would run on the vendor's defaults and not the
				// owner's; the fix is the vendor's own text, which names
				// the file and the line.
				out = append(out, Finding{Subject: "agent." + name, State: stateConfigRefused, Fix: st.Detail})
			case st.Auth == agents.AuthSecretMissing:
				// A provider's key the environment does not have: fixed
				// by the key, never by the vendor's login.
				out = append(out, Finding{Subject: "agent." + name, State: stateSecretMissing, Fix: secretMissingFix(name, st)})
			case needsLogin(st.Auth):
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

// detectStatus is the adapter's Detect in the environment a delegate run
// would get (delegateEnv), bounded by detectTimeout; ok is false when it
// could not be asked.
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
	st, err := adapter.Detect(dctx, s.delegateEnv(name, adapter))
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

// reposFinding is the roots finding: a file that allows no root refuses
// every exec plan, with a rule name that does not say so — the fix is the
// key and the widest value; a file that leaves home:// out refuses every
// exec that names no cwd (home:// is the default), though a narrower list
// may be exactly what the owner meant — said so, with the two ways out.
func (s *Server) reposFinding() (Finding, bool) {
	if s.opt.Config == nil {
		return Finding{}, false
	}
	roots := s.opt.Config.Policy.Repos.Allow
	if len(roots) == 0 {
		return Finding{
			Subject: subjectRepos, State: stateEmpty,
			Fix: "repos: { allow: [home://] } in reeve.yaml, or a narrower root: with none, every exec plan is refused as not an allowed root",
		}, true
	}
	if !policy.AllowsHome(roots) {
		return Finding{
			Subject: subjectRepos, State: stateNarrow,
			Fix: fmt.Sprintf("repos.allow is [%s] and leaves home:// out, so an exec that names no cwd (home://) and a pull from the home are refused; add home:// or \"*\" to the list, or name a cwd under an allowed root on every exec (the setup installer is not asked for a root)", strings.Join(roots, ", ")),
		}, true
	}
	return Finding{}, false
}

// delegateFinding is the delegate fence's finding: with no list every agent
// may be delegated to, and a list that names one of the node's agents is a
// fence the owner wrote; a list that names none of them closes delegate
// with a denial that does not say why.
func (s *Server) delegateFinding() (Finding, bool) {
	if s.opt.Config == nil || s.opt.Agents == nil {
		return Finding{}, false
	}
	list := s.opt.Config.Policy.Delegate.Allow
	if policy.AllowsEveryAgent(list) {
		return Finding{}, false
	}
	have := s.opt.Agents.Names()
	for _, name := range have {
		if slices.Contains(list, name) {
			return Finding{}, false
		}
	}
	return Finding{
		Subject: subjectDelegate, State: stateEmpty,
		Fix: fmt.Sprintf("policy.delegate.allow is [%s] and this node's agents are %s: add one of them to the list, or leave the list out to allow every agent", strings.Join(list, ", "), strings.Join(have, ", ")),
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

// firewallFinding is the Windows firewall (ARCHITECTURE, the platform
// limits row "Windows Firewall"): a listener other machines reach is
// dropped until an allow rule names the program, and the rule needs an
// administrator, so the fix is the two netsh lines for an elevated
// terminal. The firewall is not the daemon's to read, so the state is
// unknown, never a guess. Loopback (which the firewall lets through),
// another platform, or no listen address (the daemon reads its config)
// is no finding.
func (s *Server) firewallFinding() (Finding, bool) {
	if setupGOOS != "windows" || s.opt.Config.Listen == "" || loopbackListen(s.opt.Config.Listen) {
		return Finding{}, false
	}
	exe, err := os.Executable()
	if err != nil {
		return Finding{}, false
	}
	lines := service.FirewallLines(exe, s.opt.Config.Listen)
	if len(lines) == 0 {
		return Finding{}, false
	}
	fix := fmt.Sprintf("an inbound allow rule for this program on %s, which needs an administrator (`reeve service install --listen %s` from an elevated terminal makes it); from an elevated terminal: %s; a dismissed firewall prompt leaves a block rule, which beats any allow rule until it is deleted, and the first line clears them",
		"tcp/"+portOf(s.opt.Config.Listen), s.opt.Config.Listen, strings.Join(lines, "; then: "))
	return Finding{Subject: subjectFirewall, State: stateUnknown, Fix: fix}, true
}

// portOf is the port of a listen address, empty when it has none.
func portOf(listen string) string {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return ""
	}
	return port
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

// upgradeFinding is the outdated finding (PROTOCOL section 8.9): with
// upgrade.check on, the manifest at upgrade.manifestURL (the default when
// the file names none) is resolved under the pinned key within
// releaseCheckTimeout, and a version newer than this daemon's is the
// finding, with `reeve upgrade` as the fix. Any failure is no finding and
// no error: an update server that cannot be reached, a signature that
// does not hold or a build with no release key says nothing about this
// machine. Nothing is fetched but the manifest and its signature, once
// per doctor call, and only on the node doctor runs on.
func (s *Server) upgradeFinding(ctx context.Context) (Finding, bool) {
	cfg := s.opt.Config
	if cfg == nil || !cfg.Upgrade.CheckEnabled() {
		return Finding{}, false
	}
	manifestURL := cfg.Upgrade.ManifestURL
	if manifestURL == "" {
		manifestURL = config.DefaultManifestURL
	}
	ctx, cancel := context.WithTimeout(ctx, releaseCheckTimeout)
	defer cancel()
	m, _, _, err := s.upgradeVerifier().Resolve(ctx, manifestURL, "")
	if err != nil {
		s.opt.Log.Debug("release check", "err", err.Error())
		return Finding{}, false
	}
	if !newerVersion(m.Version, s.opt.Version) {
		return Finding{}, false
	}
	return Finding{
		Subject: subjectReeve, State: stateOutdated,
		Fix: fmt.Sprintf("reeve upgrade: reeve %s is available (this node runs %s)", m.Version, s.opt.Version),
	}, true
}

// newerVersion reports whether want is a newer release than current by
// semver precedence (semver.org, section 11): major, minor and patch
// numerically; a pre-release below the release with the same numbers;
// pre-release identifiers left to right, a numeric one before an
// alphanumeric one, numbers as numbers; build metadata ignored. A side
// that is not bare semver (a v prefix, two parts, a dev build's string)
// makes the answer false: an odd version is never newer.
func newerVersion(want, current string) bool {
	w, ok := parseSemver(want)
	if !ok {
		return false
	}
	c, ok := parseSemver(current)
	if !ok {
		return false
	}
	for i := range w.nums {
		if w.nums[i] != c.nums[i] {
			return w.nums[i] > c.nums[i]
		}
	}
	return comparePreRelease(w, c) > 0
}

// semver is a parsed version: the three numbers and the pre-release
// identifiers, nil for a release (no pre-release).
type semver struct {
	nums [3]int
	pre  []string
}

// parseSemver reads bare semver, MAJOR.MINOR.PATCH[-prerelease][+build],
// as strictly as the manifest does: no v prefix, no leading zeros in a
// number or a numeric identifier, identifiers of letters, digits and
// hyphens.
func parseSemver(s string) (semver, bool) {
	var v semver
	if core, build, found := strings.Cut(s, "+"); found {
		s = core
		if !splitIdentifiers(build, alphanumericIdentifier) {
			return v, false
		}
	}
	if core, pre, found := strings.Cut(s, "-"); found {
		s = core
		if pre == "" || !splitIdentifiers(pre, preIdentifier) {
			return v, false
		}
		v.pre = strings.Split(pre, ".")
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return v, false
	}
	for i, p := range parts {
		n, ok := number(p)
		if !ok {
			return v, false
		}
		v.nums[i] = n
	}
	return v, true
}

// splitIdentifiers reports whether s is one or more dot-separated
// identifiers that each pass ok.
func splitIdentifiers(s string, ok func(string) bool) bool {
	for _, id := range strings.Split(s, ".") {
		if !ok(id) {
			return false
		}
	}
	return true
}

// number reads a non-negative integer without leading zeros.
func number(s string) (int, bool) {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	return n, err == nil
}

// alphanumericIdentifier is a build identifier or an alphanumeric
// pre-release identifier: letters, digits and hyphens, at least one.
func alphanumericIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !identifierRune(r) {
			return false
		}
	}
	return true
}

// identifierRune is a letter, a digit or a hyphen: what a build identifier
// and an alphanumeric pre-release identifier are made of.
func identifierRune(r rune) bool {
	return r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r == '-'
}

// preIdentifier is a pre-release identifier: digits only (a numeric
// identifier, without leading zeros), or letters, digits and hyphens.
func preIdentifier(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return alphanumericIdentifier(s)
		}
	}
	_, ok := number(s)
	return ok
}

// comparePreRelease orders two versions whose numbers are equal: a
// release above any pre-release; identifiers left to right; and when every
// identifier of the shorter is equal to the other's, the longer set is
// the newer.
func comparePreRelease(a, b semver) int {
	switch {
	case a.pre == nil && b.pre == nil:
		return 0
	case a.pre == nil:
		return 1
	case b.pre == nil:
		return -1
	}
	for i := 0; i < len(a.pre) && i < len(b.pre); i++ {
		if c := compareIdentifier(a.pre[i], b.pre[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(a.pre), len(b.pre))
}

// compareIdentifier orders two pre-release identifiers: a numeric one
// below an alphanumeric one, numbers as numbers, alphanumeric in ASCII
// order.
func compareIdentifier(x, y string) int {
	nx, xNum := number(x)
	ny, yNum := number(y)
	switch {
	case xNum && yNum:
		return cmp.Compare(nx, ny)
	case xNum:
		return -1
	case yNum:
		return 1
	}
	return strings.Compare(x, y)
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
