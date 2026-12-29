package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// Profiles set from the orchestrator (PROTOCOL section 8.6). reeve.yaml is
// the owner's file and is never rewritten by the daemon: a profile set over
// RPC lives in the overlay, <data home>/profiles.json, and shadows a file
// profile of the same name. reeve.profile.set holds it to the rules the file
// is held to (config.ValidateProfile), answers the node's card re-signed,
// and is a policy mutation: gated on both faces by the delegate surface and
// policy.configure, and audited by name. The card's agents say what the
// daemon applies at spawn under the machine default.
//
// The sections travel by name only: a profile names secrets and never holds
// a value (the config's validation refuses one), so nothing here logs a
// spec, and the audit row carries the profile's name.

// The files under the data home: the overlay, and the machine default that
// agent.configure (a later milestone) writes after a verified switch.
const (
	profilesFile     = "profiles.json"
	agentDefaultFile = "agent_default.json"
)

// Where a profile comes from, as reeve.profile.list says.
const (
	profileOriginFile = "file"
	profileOriginSet  = "set"
)

// profileMethods are the profile methods, advertised with reeve.delegate by
// a daemon that has an agent to apply a profile to.
var profileMethods = []string{"reeve.profile.list", "reeve.profile.set"}

// isProfileMethod reports whether method is one of the profile methods.
func isProfileMethod(method string) bool { return slices.Contains(profileMethods, method) }

// ProfileStore is the overlay: the profiles set over RPC, kept in
// <home>/profiles.json as {"profiles": {name: spec}} in the shape of
// agent_profiles, 0600, written atomically (a temp file, then rename) and
// read once at start, here. The file's profiles are not in it: they are the
// config's, and Server.Profiles is the merge. A daemon without a data home
// keeps nothing.
type ProfileStore struct {
	home string
	mu   sync.Mutex
	set  map[string]config.Profile
	err  error // the overlay could not be read at start
}

// OpenProfiles reads the overlay under home. A file that does not parse, or
// holds a profile the config's rules refuse, is an error naming the file:
// the daemon does not start on a half-read overlay. The store is returned
// with it, empty, for a caller that goes on and wants the daemon to say so.
func OpenProfiles(home string) (*ProfileStore, error) {
	st := &ProfileStore{home: home, set: map[string]config.Profile{}}
	if err := st.load(); err != nil {
		st.err = err
		return st, err
	}
	return st, nil
}

// load reads the overlay file once.
func (st *ProfileStore) load() error {
	if st.home == "" {
		return nil
	}
	path := filepath.Join(st.home, profilesFile)
	// #nosec G304 -- the daemon's own overlay under the data root.
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	doc, err := decodeProfileDoc(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	for _, name := range slices.Sorted(maps.Keys(doc)) {
		p := doc[name]
		if err := config.ValidateProfile(name, p); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		st.set[name] = p
	}
	return nil
}

// Overlay is the overlay's profiles, copied.
func (st *ProfileStore) Overlay() map[string]config.Profile { return st.overlay() }

// overlay is the overlay's profiles, copied.
func (st *ProfileStore) overlay() map[string]config.Profile {
	st.mu.Lock()
	defer st.mu.Unlock()
	return maps.Clone(st.set)
}

// failed is the error the overlay could not be read with at start, if any.
func (st *ProfileStore) failed() error {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.err
}

// put upserts the profile: the whole overlay is written first, atomically,
// and the memory copy moves only once the file has it. A daemon without a
// data home keeps nothing, which is the caller's to refuse.
func (st *ProfileStore) put(name string, p config.Profile) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	next := maps.Clone(st.set)
	next[name] = p
	if st.home != "" {
		if err := st.write(next); err != nil {
			return err
		}
	}
	st.set = next
	return nil
}

// write publishes the profiles as the overlay file: a temp file beside it,
// 0600, flushed, then renamed over the old one, and the directory flushed
// so the new file is the one found after a crash.
func (st *ProfileStore) write(profiles map[string]config.Profile) error {
	doc := profileDoc{}
	for name, p := range profiles {
		doc[name] = specOf(p)
	}
	raw, err := json.Marshal(profileFile{Profiles: doc})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(st.home, ".profiles-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // a no-op once the rename took it
	if _, err = tmp.Write(append(raw, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err = os.Chmod(tmpName, 0o600); err != nil {
			return err
		}
	}
	if err = os.Rename(tmpName, filepath.Join(st.home, profilesFile)); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		return nil // a directory handle cannot be flushed there; the rename is atomic on NTFS
	}
	// #nosec G304 -- the daemon's own data root.
	d, err := os.Open(st.home)
	if err != nil {
		return err
	}
	if err = d.Sync(); err != nil {
		_ = d.Close()
		return err
	}
	return d.Close()
}

// The shape of a profile on the wire and on disk: the keys of agent_profiles
// in reeve.yaml (PROTOCOL section 8.6), as JSON. Every value is a name, a
// URL or a bounded literal; a secret is named (env_key, a *_FROM key) and
// never held, which config.ValidateProfile enforces before anything is kept.
type (
	profileSpec struct {
		Codex  *codexSpec  `json:"codex,omitempty"`
		Claude *claudeSpec `json:"claude,omitempty"`
	}
	codexSpec struct {
		Model    string            `json:"model,omitempty"`
		Provider *providerSpec     `json:"provider,omitempty"`
		Extra    map[string]string `json:"extra,omitempty"`
	}
	providerSpec struct {
		ID      string `json:"id,omitempty"`
		BaseURL string `json:"base_url,omitempty"`
		EnvKey  string `json:"env_key,omitempty"`
		WireAPI string `json:"wire_api,omitempty"`
	}
	claudeSpec struct {
		Model string            `json:"model,omitempty"`
		Env   map[string]string `json:"env,omitempty"`
	}
	profileDoc  map[string]profileSpec
	profileFile struct {
		Profiles profileDoc `json:"profiles"`
	}
)

// profile is the spec as the config holds a profile.
func (s profileSpec) profile() config.Profile {
	var p config.Profile
	if s.Codex != nil {
		c := &config.CodexProfile{Model: s.Codex.Model, Extra: maps.Clone(s.Codex.Extra)}
		if pr := s.Codex.Provider; pr != nil {
			c.Provider = &config.Provider{ID: pr.ID, BaseURL: pr.BaseURL, EnvKey: pr.EnvKey, WireAPI: pr.WireAPI}
		}
		p.Codex = c
	}
	if s.Claude != nil {
		p.Claude = &config.ClaudeProfile{Model: s.Claude.Model, Env: maps.Clone(s.Claude.Env)}
	}
	return p
}

// specOf is the profile as the wire and the overlay file carry it.
func specOf(p config.Profile) profileSpec {
	var s profileSpec
	if p.Codex != nil {
		c := &codexSpec{Model: p.Codex.Model, Extra: p.Codex.Extra}
		if pr := p.Codex.Provider; pr != nil {
			c.Provider = &providerSpec{ID: pr.ID, BaseURL: pr.BaseURL, EnvKey: pr.EnvKey, WireAPI: pr.WireAPI}
		}
		s.Codex = c
	}
	if p.Claude != nil {
		s.Claude = &claudeSpec{Model: p.Claude.Model, Env: p.Claude.Env}
	}
	return s
}

// decodeProfileDoc reads the overlay document strictly: a key the shape
// does not have, or a value of the wrong type, is an error whose text names
// keys and Go types and never a value.
func decodeProfileDoc(raw []byte) (map[string]config.Profile, error) {
	var doc profileFile
	if err := decodeStrict(raw, &doc); err != nil {
		return nil, err
	}
	out := make(map[string]config.Profile, len(doc.Profiles))
	for name, spec := range doc.Profiles {
		out[name] = spec.profile()
	}
	return out, nil
}

// decodeProfileSpec reads one spec, the spec of reeve.profile.set, as
// strictly as the overlay file.
func decodeProfileSpec(raw []byte) (config.Profile, error) {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return config.Profile{}, errors.New("spec is required: a profile's codex or claude section")
	}
	var spec profileSpec
	if err := decodeStrict(raw, &spec); err != nil {
		return config.Profile{}, err
	}
	return spec.profile(), nil
}

// decodeStrict is json.Decode with unknown keys refused. An unknown key is
// named; a value of the wrong type is not, and the answer says so.
func decodeStrict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		// The decoder's unknown-field error is a plain error naming the
		// key; a type error names Go types, and is answered generically.
		if field, ok := strings.CutPrefix(err.Error(), `json: unknown field `); ok {
			return fmt.Errorf("has no key %s (codex, claude: model, provider, extra, env)", field)
		}
		return errors.New("does not match a profile (codex, claude: model, provider {id, base_url, env_key, wire_api}, extra, env), as strings")
	}
	return nil
}

// Profiles is every profile this node holds: reeve.yaml's, and the
// overlay's shadowing a file profile of the same name.
func (s *Server) Profiles() map[string]config.Profile {
	out := maps.Clone(s.opt.Config.AgentProfiles)
	if out == nil {
		out = map[string]config.Profile{}
	}
	for name, p := range s.profiles.overlay() {
		out[name] = p
	}
	return out
}

// ProfileFor answers the profile name and where it comes from: the file
// (reeve.yaml) or the overlay (set over RPC), which shadows the file.
func (s *Server) ProfileFor(name string) (config.Profile, string, bool) {
	if p, ok := s.profiles.overlay()[name]; ok {
		return p, profileOriginSet, true
	}
	p, ok := s.opt.Config.AgentProfiles[name]
	return p, profileOriginFile, ok
}

// handleProfileMethod is the profile methods' gate and dispatch, the same
// on both faces. The gate is first: the owner, a paired principal with the
// delegate surface, then policy.configure.
func (s *Server) handleProfileMethod(req *wire.Request, principal wire.Principal) (any, *wire.Error) {
	if e := s.profileGate(principal); e != nil {
		return nil, e
	}
	switch req.Method {
	case "reeve.profile.list":
		var p struct {
			Target string `json:"target"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		if e := s.profileTarget(p.Target); e != nil {
			return nil, e
		}
		if e := s.profileStoreReady(); e != nil {
			return nil, e
		}
		return s.profileList(), nil
	case "reeve.profile.set":
		var p struct {
			Target string          `json:"target"`
			Name   string          `json:"name"`
			Spec   json.RawMessage `json:"spec"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		if e := s.profileTarget(p.Target); e != nil {
			return nil, e
		}
		if e := s.profileStoreReady(); e != nil {
			return nil, e
		}
		if s.opt.Home == "" {
			return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "this daemon has no data root to keep a profile in")
		}
		// The name and the spec are held to the file's own rules; the
		// config's text names keys and sizes, never a value.
		prof, err := decodeProfileSpec(p.Spec)
		if err != nil {
			return nil, invalidParam("spec", "spec %v", err)
		}
		if err := config.ValidateProfile(p.Name, prof); err != nil {
			return nil, invalidParam("spec", "%v", err)
		}
		if err := s.profiles.put(p.Name, prof); err != nil {
			s.opt.Log.Error("profiles", "err", err.Error())
			return nil, wire.NewError(wire.CodeInternalError, "internal_error", "the profile overlay could not be written")
		}
		s.auditProfile(principal, "profile.set", p.Name)
		// The card is signed content: the overlay may have changed what
		// the default profile declares, so the card is projected and
		// signed again.
		s.resign()
		return s.viewCard(principal), nil
	}
	return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q not found", req.Method)
}

// profileGate is what both profile methods ask of the caller, on both
// faces (PROTOCOL sections 7 and 8.6): the owner passes; a paired
// principal needs the delegate surface, the surface delegate needs, and is
// refused with its rule text; then policy.configure. Under owner, profiles
// are the owner's (rule configure.owner). Under approval a paired
// principal is refused too, with configure.approval: a profile is
// configuration the owner sets on the machine (`reeve profile set`), not a
// job that can wait for an approval.
func (s *Server) profileGate(p wire.Principal) *wire.Error {
	if p.Owner {
		return nil
	}
	if !slices.Contains(p.Surfaces, policy.SurfaceDelegate) {
		return wire.Errf(wire.CodePolicyDenied, "surface.exec", "%s is not a surface granted to %s: pair with the surface granted: `reeve pair request --to <url> --surface %s`", policy.SurfaceDelegate, p.Subject, policy.SurfaceDelegate)
	}
	if s.opt.Config.Policy.Configure == config.ConfigureApproval {
		e := wire.NewError(wire.CodePolicyDenied, "policy_denied", "a profile is set by the owner on the machine (`reeve profile set`): policy.configure is approval, and a profile is configuration, not a job that can wait for one")
		e.Data.Rule = "configure.approval"
		return e
	}
	e := wire.NewError(wire.CodePolicyDenied, "policy_denied", "policy.configure is owner: a profile is set by the owner on the machine (`reeve profile set`)")
	e.Data.Rule = "configure.owner"
	return e
}

// profileTarget refuses a target that is another node: the orchestrator
// routes a fleet change through the proxy, node by node.
func (s *Server) profileTarget(target string) *wire.Error {
	switch target {
	case "", s.opt.Config.Node.Name, s.Card().NodeID:
		return nil
	}
	return invalidParam("target", "this daemon runs on %q; %q is another node's: route it through the proxy", s.opt.Config.Node.Name, target)
}

// profileStoreReady is internal_error while the overlay could not be read
// at start: nothing is known of it, so nothing is answered from it.
func (s *Server) profileStoreReady() *wire.Error {
	if err := s.profiles.failed(); err != nil {
		return wire.NewError(wire.CodeInternalError, "internal_error", "the profile overlay could not be read at start; the daemon's log names the file")
	}
	return nil
}

// profileEntry is one profile of reeve.profile.list: its name, where it
// comes from, whether it is the one a delegate that names no profile gets,
// and its sections as the config declares them (names and URLs; a profile
// holds no value).
type profileEntry struct {
	Name    string      `json:"name"`
	Origin  string      `json:"origin"`
	Default bool        `json:"default"`
	Codex   *codexSpec  `json:"codex,omitempty"`
	Claude  *claudeSpec `json:"claude,omitempty"`
}

// profileListResult is reeve.profile.list's result, by name.
type profileListResult struct {
	Profiles []profileEntry `json:"profiles"`
}

// profileList is every profile by name, the overlay shadowing the file.
func (s *Server) profileList() profileListResult {
	profiles := s.Profiles()
	def := s.defaultProfileName()
	out := profileListResult{Profiles: make([]profileEntry, 0, len(profiles))}
	for _, name := range slices.Sorted(maps.Keys(profiles)) {
		spec := specOf(profiles[name])
		e := profileEntry{Name: name, Default: name == def}
		if _, origin, _ := s.ProfileFor(name); origin == profileOriginSet {
			e.Origin = profileOriginSet
		} else {
			e.Origin = profileOriginFile
		}
		e.Codex, e.Claude = spec.Codex, spec.Claude
		out.Profiles = append(out.Profiles, e)
	}
	return out
}

// auditProfile records profile.set in the audit chain: kind
// policy_mutation, the principal, the profile's name in the detail and
// nothing of the spec (PROTOCOL section 16).
func (s *Server) auditProfile(p wire.Principal, op, name string) {
	if s.opt.Audit == nil {
		return
	}
	if _, err := s.opt.Audit.Append(audit.Row{
		Kind: "policy_mutation", Op: op, Principal: p.Subject, OnBehalfOf: p.OnBehalfOf,
		Target: s.opt.Config.Node.Name, Outcome: "allowed", Detail: "profile " + name,
	}); err != nil {
		s.opt.Log.Error("audit", "err", err)
	}
}

// projectFacts writes onto the card what the daemon applies at spawn
// (PROTOCOL section 5), for every agent it lists and the agent.*
// capability of each: the profile a delegate that names none gets (the
// machine default, else the file's) when that profile has a section for
// the agent, else null; the model that section declares, or null; the host
// of its custom base URL, or null. The three keys are then present: the
// owner's shape, signed as the rest of the card is. The vendor's own
// files are never read for this: the card says what the daemon does.
func (s *Server) projectFacts(c *wire.Card) {
	for i := range c.Agents {
		a := &c.Agents[i]
		a.Profile, a.Model, a.Endpoint = s.agentFacts(a.Name)
		*a = a.WithFacts()
	}
	prefix := card.CapPrefix + "agent."
	for i := range c.Capabilities {
		k := &c.Capabilities[i]
		name, ok := strings.CutPrefix(k.ID, prefix)
		if !ok {
			continue
		}
		k.Profile, k.Model, k.Endpoint = s.agentFacts(name)
		*k = k.WithFacts()
	}
}

// agentFacts is (profile, model, endpoint) the daemon applies to agent at
// spawn: nothing when no default covers it.
func (s *Server) agentFacts(agent string) (profile, model, endpoint string) {
	profile = s.defaultProfile(agent)
	if profile == "" {
		return "", "", ""
	}
	p, _, _ := s.ProfileFor(profile)
	switch {
	case agent == agentCodex && p.Codex != nil:
		model = p.Codex.Model
		if pr := p.Codex.Provider; pr != nil {
			endpoint = hostOf(pr.BaseURL)
		}
	case agent == agentClaude && p.Claude != nil:
		model, endpoint = p.Claude.Model, hostOf(p.Claude.Env["ANTHROPIC_BASE_URL"])
	}
	return profile, model, endpoint
}

// hostOf is the host of a base URL, without its port and credentials; ""
// for what does not parse as one.
func hostOf(u string) string {
	parsed, err := url.Parse(u)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

// resign projects the current card again and signs it: what the daemon
// applies at spawn is signed content, and a profile set over RPC may change
// what the default declares.
func (s *Server) resign() {
	c := s.Card()
	c.Sig, c.Stale = nil, false
	s.SetCard(c)
}

// withoutFacts is the card as every tier but the owner's sees it
// (PROTOCOL section 5): profile, model and endpoint absent, not null.
// card.Project has already blanked their values on a copy; this drops the
// keys an owner's card carries for an empty value.
func withoutFacts(c wire.Card) wire.Card {
	for i := range c.Agents {
		c.Agents[i] = c.Agents[i].WithoutFacts()
	}
	for i := range c.Capabilities {
		c.Capabilities[i] = c.Capabilities[i].WithoutFacts()
	}
	return c
}
