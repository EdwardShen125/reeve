package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// Login assistance (PROTOCOL section 8.7): reeve.agent.login runs the
// vendor's login as a detached job. For Codex that is `codex login
// --device-auth` (the flag's spelling verified read-only on 0.144.6 with
// `codex login --help`): the CLI prints a URL and a one-time code, which
// travel as one auth.required event so the human completes the login from
// any device, and the job is auth-required until the CLI exits. What the
// CLI prints was not observed (running it starts a login): the parse
// follows the output several published guides show, where the code stands
// on a line that says "code" and the URL on a line of its own
// (https://auth.openai.com/codex/device), with "(expires in 15 minutes)".
//
// Claude Code's login shows a URL and takes a pasted code on stdin, and no
// RPC carries stdin to a job yet, so the job ends at once, failed, with
// the finding that names the vendor's own way: `claude setup-token` on a
// machine with a browser (verified: `claude setup-token --help` on
// 2.1.296 says "Set up a long-lived authentication token (requires Claude
// subscription)"), then the token placed as CLAUDE_CODE_OAUTH_TOKEN, which
// a profile names as CLAUDE_CODE_OAUTH_TOKEN_FROM in its claude.env with
// the value set by `reeve secret set`.
//
// The token lands in the vendor's own storage on the target: the CLI
// writes it, and reeve never reads it. Nothing here logs a line the CLI
// printed beyond the job's own event stream, which is the human's to read.

const (
	// methodAgentLogin is the RPC's name.
	methodAgentLogin = "reeve.agent.login"
	// reasonLogin is a login CLI that exited non-zero.
	reasonLogin = "login"
	// reasonRegionBlocked is a device login the vendor's endpoint refused
	// by region or network: its 403 in the CLI's lines.
	reasonRegionBlocked = "region_blocked"
	// reasonInteractive is a login reeve cannot run for the human.
	reasonInteractive = "interactive"

	// authPrompt is what the human does with the URL and the code.
	authPrompt = "open the URL and enter the code"
	// loginTextMax bounds the CLI's last lines kept as the job's text.
	loginTextMax = 4 << 10
	// authGrace is how long the event waits once the URL and the code are
	// known, for the lines that follow them (the code's expiry); a CLI
	// that exits first gets the event at once.
	authGrace = 2 * time.Second
)

// regionRefusal is the vendor's endpoint refusing the device-code request
// by region or network, as the CLI's lines say it (observed on a node:
// "device code request failed with status 403 Forbidden").
var regionRefusal = regexp.MustCompile(`(?i)\b403\b|\bforbidden\b|not available in (your|this) (country|region)|unsupported_country`)

// regionHint is what the job's text says after such a refusal: the login
// is not the way in from this network, and what needs none.
const regionHint = "\nThe vendor's endpoint refused the device code request (403): the login is not available from this network or region. " +
	"A codex that talks to a third-party provider (model_provider in its config.toml, its key in the environment or a reeve secret) or reads OPENAI_API_KEY needs no login; reeve doctor says which this node lacks."

// loginCeiling is how long the login CLI may run: a device code is good
// for fifteen minutes, and a human types it in well under that. A variable
// for the tests.
var loginCeiling = 10 * time.Minute

// The device-code output: a code of upper-case letters and digits with a
// dash, a URL, and how long the code is good for.
var (
	deviceCodeRe = regexp.MustCompile(`\b[A-Z0-9]{4,}-[A-Z0-9]{4,}\b`)
	urlRe        = regexp.MustCompile(`https://[^\s"'<>]+`)
	expiresRe    = regexp.MustCompile(`(?i)\bexpires? in (\d+) (minutes?|mins?|seconds?|secs?)\b`)
)

// deviceAuth is the parse of a login CLI's output: the first URL, the
// code on a line that speaks of one (or standing alone), the expiry the
// CLI named, and the last lines for the job's text. done says the
// auth.required event was written.
type deviceAuth struct {
	agent string
	url   string
	code  string
	ttl   int
	last  []string
}

// feed takes one output line and reports whether the URL and the code are
// both known; payload is the event once they are.
func (d *deviceAuth) feed(line string) bool {
	d.last = append(d.last, line)
	if len(d.last) > 20 {
		d.last = d.last[len(d.last)-20:]
	}
	if d.url == "" {
		if u := urlRe.FindString(line); u != "" {
			d.url = strings.TrimRight(u, ".,;)")
		}
	}
	if d.code == "" {
		trimmed := strings.TrimSpace(line)
		for _, tok := range deviceCodeRe.FindAllString(line, -1) {
			// A code stands alone on its line or on a line that says
			// "code"; anything else upper-case with a dash is noise.
			if strings.Contains(strings.ToLower(line), "code") || tok == trimmed {
				d.code = tok
				break
			}
		}
	}
	if d.ttl == 0 {
		if m := expiresRe.FindStringSubmatch(line); m != nil {
			n, _ := strconv.Atoi(m[1])
			if n > 0 {
				d.ttl = n * 60
				if strings.HasPrefix(strings.ToLower(m[2]), "s") {
					d.ttl = n
				}
			}
		}
	}
	return d.url != "" && d.code != ""
}

// payload is the auth.required event: both are known.
func (d *deviceAuth) payload() (wire.AuthRequiredPayload, bool) {
	if d.url == "" || d.code == "" {
		return wire.AuthRequiredPayload{}, false
	}
	return wire.AuthRequiredPayload{Agent: d.agent, URL: d.url, Code: d.code, Prompt: authPrompt, ExpiresInSec: d.ttl}, true
}

// text is the CLI's last lines, bounded.
func (d *deviceAuth) text() string {
	return cutAt(strings.Join(d.last, "\n"), loginTextMax)
}

// vendorLogin is the login command reeve runs for the agent, through the
// runner with no shell; false for an agent whose login needs a human at a
// terminal.
func vendorLogin(agent string) (string, bool) {
	if agent == agentCodex {
		return "codex login --device-auth", true
	}
	return "", false
}

// agentLogin is reeve.agent.login: the target, the gate (the owner, or a
// paired principal with the delegate surface), the agent, then the job.
func (s *Server) agentLogin(principal wire.Principal, target, agent string) (wire.Job, *wire.Error) {
	if s.opt.Jobs == nil {
		return wire.Job{}, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "this daemon runs no jobs")
	}
	if s.opt.Home == "" {
		return wire.Job{}, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "this daemon has no data root to keep a job's output in")
	}
	if e := s.profileTarget(target); e != nil {
		return wire.Job{}, e
	}
	if e := s.loginGate(principal); e != nil {
		return wire.Job{}, e
	}
	if s.opt.Agents == nil || s.opt.Agents.Get(agent) == nil {
		return wire.Job{}, invalidParam("agent", "agent %q is not one this node knows (%s)", agent, strings.Join(knownAgents(s.opt.Agents), ", "))
	}
	// An agent that is not installed cannot log in: the fix is the
	// installer, which doctor names. One whose credential is not the
	// vendor's login — a third-party provider's key, an API key in the
	// environment, a cloud provider — is refused with that said: the login
	// is beside the point there, and on one node it met a 403 (the
	// device-code endpoint refuses by region) over a codex that ran.
	if st, ok := s.detectStatus(context.Background(), agent); ok {
		if !st.Installed {
			return wire.Job{}, invalidParam("agent", "agent %q is not installed on this target; install it first (%s)", agent, installFix(agent))
		}
		if text, refuse := agentNeedsNoLogin(agent, st); refuse {
			return wire.Job{}, invalidParam("agent", "%s", text)
		}
	}
	name := s.opt.Config.Node.Name
	now := s.opt.Now().UTC()
	j := wire.Job{JobID: newID("j"), Target: name, Op: wire.OpLogin, Principal: principal.Subject, OnBehalfOf: principal.OnBehalfOf, CreatedAt: now, UpdatedAt: now}
	cmd, runnable := vendorLogin(agent)
	if !runnable {
		// The job ends at once: nothing can run, and the text says what
		// to do instead.
		j.State, j.Deadline = wire.JobFailed, now
		j.Result = &wire.JobResult{FinalMessage: interactiveText(agent)}
		if err := s.opt.Jobs.PutJob(j); err != nil {
			return wire.Job{}, s.internal(err)
		}
		if _, err := s.opt.Jobs.AppendEvent(j.JobID, wire.EvJobPhase, phasePayload{Phase: wire.JobFailed, Reason: reasonInteractive, StdoutTail: interactiveText(agent)}); err != nil {
			return wire.Job{}, s.internal(err)
		}
		s.auditLogin(j, principal, agent, "failed", reasonInteractive)
		return j, nil
	}
	j.Deadline = now.Add(loginCeiling)
	if err := s.opt.Jobs.PutJob(j); err != nil {
		return wire.Job{}, s.internal(err)
	}
	if _, err := s.opt.Jobs.AppendEvent(j.JobID, wire.EvJobPhase, phasePayload{Phase: wire.JobSubmitted}); err != nil {
		return wire.Job{}, s.internal(err)
	}
	s.auditLogin(j, principal, agent, "allowed", "")
	jctx, cancel := context.WithCancel(context.Background())
	rr := &run{cancel: cancel, wake: make(chan struct{}, 1), done: make(chan struct{})}
	s.runs.add(j.JobID, rr)
	go s.runLogin(jctx, rr, j, agent, cmd)
	j, _, _ = s.opt.Jobs.Job(j.JobID)
	return j, nil
}

// loginGate is what agent.login asks of the caller (PROTOCOL section 8.7):
// the owner, or a paired principal with the delegate surface; anyone else
// is refused with the surface's rule text, as delegate and the profile
// methods refuse.
func (s *Server) loginGate(p wire.Principal) *wire.Error {
	if p.Owner {
		return nil
	}
	if !slices.Contains(p.Surfaces, policy.SurfaceDelegate) {
		return wire.Errf(wire.CodePolicyDenied, "surface.exec", "%s is not a surface granted to %s: pair with the surface granted: `reeve pair request --to <url> --surface %s`", policy.SurfaceDelegate, p.Subject, policy.SurfaceDelegate)
	}
	return nil
}

// interactiveText is the finding for a login that needs a terminal: the
// vendor's own way, the token's placement, and the known costs.
func interactiveText(agent string) string {
	if agent == agentClaude {
		return "Claude Code's login shows a URL and takes a pasted code on stdin, which no RPC carries to a job, so reeve cannot run it here.\n" +
			"On a machine with a browser run `claude setup-token` (a long-lived token; it requires a Claude subscription), then place the token on the target as CLAUDE_CODE_OAUTH_TOKEN: name it CLAUDE_CODE_OAUTH_TOKEN_FROM in a profile's claude.env and set the value with `reeve secret set <name>`.\n" +
			"Known costs: behind a non-Anthropic ANTHROPIC_BASE_URL, Claude Code turns off Remote Control and some connectors (PROTOCOL 8.6)."
	}
	return "reeve has no login command to run for " + agent + "; log in with the vendor's own CLI on this machine."
}

// runLogin is the job's goroutine: the vendor's CLI through the runner,
// its lines as log.line events, the URL and the code as one auth.required
// event, then the terminal record and the re-probe. The job is under the
// runs registry, so jobs.cancel ends it and a restart fails it.
func (s *Server) runLogin(ctx context.Context, rr *run, j wire.Job, agent, cmd string) {
	defer close(rr.done)
	defer s.runs.remove(j.JobID)
	defer rr.cancel()
	defer s.reprobe(agent)
	ctx, cancel := context.WithTimeout(ctx, loginCeiling)
	defer cancel()
	s.setPhase(j.JobID, wire.JobWorking, phasePayload{Phase: wire.JobWorking})
	dir := filepath.Join(s.opt.Home, "artifacts", j.JobID)
	// #nosec G302 -- a directory needs the owner's exec bit; 0700 keeps others out.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		s.finish(j, wire.JobFailed, "artifact_dir", exec.Result{ExitCode: notRun}, err)
		return
	}
	outF, errF, err := loginOutputs(dir)
	if err != nil {
		s.finish(j, wire.JobFailed, "artifact_dir", exec.Result{ExitCode: notRun}, err)
		return
	}
	defer func() { _ = outF.Close() }()
	defer func() { _ = errF.Close() }()
	lines := s.lineSink(j.JobID)
	parse := &deviceAuth{agent: agent}
	// parse, timer and sent are shared by the runner's line callback and
	// the timer goroutine that emits the event: under emitMu, every access.
	var (
		emitMu sync.Mutex
		sent   bool
		timer  *time.Timer
	)
	emit := func() {
		emitMu.Lock()
		defer emitMu.Unlock()
		pl, ok := parse.payload()
		if !ok || sent {
			return
		}
		sent = true
		// The lines before the event are on the log before it is.
		lines.flush()
		s.authRequired(j, pl)
	}
	opts := exec.Options{Stdout: outF, Stderr: errF, Lines: func(line string) {
		lines.add(line)
		// Once the URL and the code are known the event follows within
		// authGrace, with whatever the next lines said of the expiry.
		emitMu.Lock()
		defer emitMu.Unlock()
		if parse.feed(line) && timer == nil {
			timer = time.AfterFunc(authGrace, emit)
		}
	}}
	res, rerr := s.opt.Runner(ctx, wire.ExecPlan{Cmd: cmd, Cwd: "home://", TimeoutSec: int(loginCeiling / time.Second), Egress: true}, opts)
	lines.stop()
	// The runner returned: no line follows, so a pending event goes now,
	// before the terminal record. The timer is stopped under the lock; an
	// emit it started already is serialized with this one by the lock, and
	// the second finds sent.
	emitMu.Lock()
	if timer != nil {
		timer.Stop()
		timer = nil
	}
	emitMu.Unlock()
	emit()
	emitMu.Lock()
	text := parse.text()
	emitMu.Unlock()
	state, reason := loginOutcome(ctx, res, rerr, text)
	if reason == reasonRegionBlocked {
		text = cutAt(text+regionHint, loginTextMax)
	}
	if rerr != nil && state != wire.JobCanceled {
		s.opt.Log.Error("login", "job", j.JobID, "err", rerr)
	}
	if text != "" {
		s.updateJob(j.JobID, func(stored *wire.Job) {
			if stored.Result == nil {
				stored.Result = &wire.JobResult{}
			}
			stored.Result.FinalMessage = text
		})
	}
	s.finish(j, state, reason, res, nil)
}

// loginOutcome is how the job ends: the ceiling is a timeout, a cancel is
// canceled, a CLI that could not run is a runner error, one that exited
// non-zero failed the login — by the endpoint's region refusal when its
// lines say so — and exit 0 completed it.
func loginOutcome(ctx context.Context, res exec.Result, rerr error, text string) (string, string) {
	switch {
	case ctx.Err() != nil && errors.Is(ctx.Err(), context.DeadlineExceeded):
		return wire.JobFailed, reasonTimeout
	case ctx.Err() != nil:
		return wire.JobCanceled, reasonCanceled
	case rerr != nil:
		return wire.JobFailed, "runner_error"
	case res.TimedOut:
		return wire.JobFailed, reasonTimeout
	case res.ExitCode == 0:
		return wire.JobCompleted, ""
	case regionRefusal.MatchString(text):
		return wire.JobFailed, reasonRegionBlocked
	}
	return wire.JobFailed, reasonLogin
}

// authRequired records the one auth.required event, then makes the job
// auth-required once the event is readable.
func (s *Server) authRequired(j wire.Job, pl wire.AuthRequiredPayload) {
	if _, err := s.opt.Jobs.AppendEvent(j.JobID, wire.EvAuthRequired, pl); err != nil {
		s.opt.Log.Error("job", "id", j.JobID, "err", err)
		return
	}
	s.updateJob(j.JobID, func(stored *wire.Job) {
		stored.State, stored.UpdatedAt, stored.Phase = wire.JobAuthRequired, s.opt.Now().UTC(), ""
	})
}

// loginOutputs opens the job's stdout and stderr files under its artifact
// directory, as an exec job's.
func loginOutputs(dir string) (*os.File, *os.File, error) {
	// #nosec G304 -- artifacts under the user's own reeve data root.
	outF, err := os.OpenFile(filepath.Join(dir, "stdout"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, nil, err
	}
	// #nosec G304 -- artifacts under the user's own reeve data root.
	errF, err := os.OpenFile(filepath.Join(dir, "stderr"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		_ = outF.Close()
		return nil, nil, err
	}
	return outF, errF, nil
}

// auditLogin records agent.login in the audit chain by agent and outcome;
// nothing of what the CLI printed.
func (s *Server) auditLogin(j wire.Job, p wire.Principal, agent, outcome, reason string) {
	if s.opt.Audit == nil {
		return
	}
	detail := "agent " + agent
	if reason != "" {
		detail += ": " + reason
	}
	if _, err := s.opt.Audit.Append(audit.Row{Kind: "decision", Op: wire.OpLogin, JobID: j.JobID, Principal: p.Subject, OnBehalfOf: p.OnBehalfOf, Target: j.Target, Outcome: outcome, Detail: detail}); err != nil {
		s.opt.Log.Error("audit", "err", err)
	}
}
