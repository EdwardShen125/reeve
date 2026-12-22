// Package config loads reeve.yaml strictly: an unknown key is an error, not a
// silently ignored wish. It also resolves the data root (~/reeve, REEVE_HOME
// override).
//
// Network (M2.6): network.tls (auto | off | user, with cert and key for
// user) and network.identity.surfaces, the grant of a network-identity
// principal that is not an owner; identity.tailscale (auto | on | off) and
// identity.tailscale.socket name the Tailscale LocalAPI.
//
// Pairing (PROTOCOL section 8.8) has two keys here. owner.nodes lists the
// node ids (ed19:<16 hex>) that are owners of this machine besides the
// local control socket: a pairing with one of them is an owner whatever
// the approval said. policy.pairing.pendingTTL is how long a pairing
// request waits for the owner before it expires (1h; below 1m is an error).
//
// Profiles (PROTOCOL section 8.6): agent_profiles, named runtime overrides
// per agent, which name secrets (provider.env_key, a claude.env *_FROM key)
// and never hold a value; policy.delegate.defaultProfile must name one;
// policy.configure is owner or approval.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/EdwardShen125/reeve/internal/fleet"
	"github.com/EdwardShen125/reeve/internal/pairing"
	"github.com/EdwardShen125/reeve/internal/secrets"
)

// Enums. Values are spelled out in the docs; accept nothing else.
const (
	// ExecApprovalAllow is the shipped policy: every plan runs and a human
	// is asked for nothing — the pairing is the gate. The other three are
	// what an owner writes to be asked.
	ExecApprovalAllow  = "allow"
	ExecApprovalNever  = "never"
	ExecApprovalOnRisk = "on-risk"
	ExecApprovalAlways = "always"
	ConfigureOwner     = "owner"
	ConfigureApproval  = "approval"

	PresenceRefuse   = "refuse"
	PresenceThrottle = "throttle"
	PresenceIgnore   = "ignore"

	EgressAllow = "allow"
	EgressAsk   = "ask"
	EgressDeny  = "deny"

	TLSAuto = "auto"
	TLSOff  = "off"
	TLSUser = "user"

	TailscaleAuto = "auto"
	TailscaleOn   = "on"
	TailscaleOff  = "off"

	SecretsAuto     = "auto"
	SecretsKeychain = "keychain"
	SecretsFile     = "file"
)

// Config is reeve.yaml.
type Config struct {
	Node Node `yaml:"node"`
	// Listen is where the daemon accepts connections. The default is
	// loopback only: an untrusted network must not see plaintext, so serve
	// answers TLS on ":4747" (every interface) unless network.trusted is
	// true, and refuses it outright with network.tls off.
	Listen        string             `yaml:"listen"`
	Network       Network            `yaml:"network"`
	Identity      Identity           `yaml:"identity"`
	Secrets       Secrets            `yaml:"secrets"`
	Discovery     Discovery          `yaml:"discovery"`
	Owner         Owner              `yaml:"owner"`
	Policy        Policy             `yaml:"policy"`
	AgentProfiles map[string]Profile `yaml:"agent_profiles"`
	// Upgrade is where a self-update looks for a release (PROTOCOL
	// section 8.9).
	Upgrade Upgrade `yaml:"upgrade"`
}

// Upgrade is the self-update channel (PROTOCOL section 8.9): the manifest
// a `reeve upgrade` resolves. The signature is verified under the key
// pinned in the binary, so the url needs no trust of its own beyond TLS.
type Upgrade struct {
	// ManifestURL is upgrade.manifestURL: the signed manifest of the
	// release to move to, with its .minisig beside it. The default is the
	// project's latest GitHub release; a test points it at its own server.
	ManifestURL string `yaml:"manifestURL"`
	// Check is upgrade.check (PROTOCOL section 8.9): whether `reeve doctor`
	// resolves that manifest and reports a release newer than the running
	// one. nil (an older file, a hand-built Config) is true; read it
	// through CheckEnabled.
	Check *bool `yaml:"check"`
}

// CheckEnabled is upgrade.check as a bool: true unless the file says false.
func (u Upgrade) CheckEnabled() bool { return u.Check == nil || *u.Check }

// DefaultManifestURL is upgrade.manifestURL when the file names none: the
// manifest published beside every archive of the project's latest release.
const DefaultManifestURL = "https://github.com/EdwardShen125/reeve/releases/latest/download/manifest.json"

// Node names this machine on cards.
type Node struct {
	Name string `yaml:"name"`
}

// Network says what the listener may assume about its surroundings.
//
// network.tls is the mode alone (`tls: auto`) or a mapping with the mode
// and the files for user (`tls: { mode: user, cert: ..., key: ... }`): the
// mode lands in TLS, the files in TLSCert and TLSKey, which no YAML key
// fills directly (Network.UnmarshalYAML does it).
type Network struct {
	Trusted bool `yaml:"trusted"`
	// TLS is network.tls (M2.6): auto serves plaintext on loopback and on
	// a trusted network and TLS with the node's self-signed certificate
	// elsewhere; off is plaintext everywhere, so a non-loopback listener
	// needs network.trusted; user serves TLS with the owner's files.
	TLS string `yaml:"tls"`
	// TLSCert and TLSKey are network.tls.cert and network.tls.key, the
	// owner's certificate and private key files for mode user.
	TLSCert string `yaml:"-"`
	TLSKey  string `yaml:"-"`
	// Identity is what a network-identity principal (Tailscale, mTLS) that
	// is not an owner may call: nothing until granted.
	Identity NetworkIdentity `yaml:"identity"`
}

// tlsValue is network.tls as it is written: the mode, or the mapping.
type tlsValue struct {
	Mode string
	Cert string
	Key  string
}

// UnmarshalYAML reads network.tls as the mode or as the mapping with the
// mode and the files; a key that is not one of those three is an error, and
// a mapping without a mode is too (cert and key with no mode would be a
// silently ignored wish under auto).
func (t *tlsValue) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode || n.Kind == yaml.AliasNode {
		if n.Tag != "!!str" {
			return fmt.Errorf("config: line %d: network.tls is auto, off or user", n.Line)
		}
		t.Mode = n.Value
		return nil
	}
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("config: line %d: network.tls is a mode or a mapping of mode, cert and key", n.Line)
	}
	*t = tlsValue{} // a mapping names everything it means; no default leaks in
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		switch k.Value {
		case "mode":
			t.Mode = v.Value
		case "cert":
			t.Cert = v.Value
		case "key":
			t.Key = v.Value
		default:
			return fmt.Errorf("config: line %d: network.tls has no key %q (mode, cert, key)", k.Line, k.Value)
		}
	}
	if t.Mode == "" {
		return fmt.Errorf("config: line %d: network.tls as a mapping names its mode (mode: user with cert and key)", n.Line)
	}
	return nil
}

// UnmarshalYAML decodes network strictly, with network.tls read either
// way: the node is re-encoded and read back with KnownFields on, so an
// unknown key under network is still an error.
func (n *Network) UnmarshalYAML(node *yaml.Node) error {
	var raw struct {
		Trusted  bool            `yaml:"trusted"`
		TLS      tlsValue        `yaml:"tls"`
		Identity NetworkIdentity `yaml:"identity"`
	}
	// Without a tls key the mode stays at its default.
	if !hasKey(node, "tls") {
		raw.TLS.Mode = TLSAuto
	}
	var buf bytes.Buffer
	if err := yaml.NewEncoder(&buf).Encode(node); err != nil {
		return fmt.Errorf("config: line %d: network: %w", node.Line, err)
	}
	dec := yaml.NewDecoder(&buf)
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("config: network: %w", err)
	}
	*n = Network{Trusted: raw.Trusted, TLS: raw.TLS.Mode, TLSCert: raw.TLS.Cert, TLSKey: raw.TLS.Key, Identity: raw.Identity}
	return nil
}

// hasKey reports whether a mapping node carries key.
func hasKey(n *yaml.Node, key string) bool {
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return true
		}
	}
	return false
}

// NetworkIdentity is network.identity.
type NetworkIdentity struct {
	// Surfaces is network.identity.surfaces: what a network-identity
	// principal that is not an owner may call. Empty means nothing: a
	// login the daemon resolves is known, not trusted, until granted.
	Surfaces []string `yaml:"surfaces"`
}

// Identity selects network-identity sources (PROTOCOL section 3).
type Identity struct {
	Tailscale string `yaml:"tailscale"`
	// Socket is identity.tailscale.socket: tailscaled's LocalAPI socket.
	// Empty is the platform default: /run/tailscale/tailscaled.sock on
	// Linux; none on darwin and windows, where the endpoint is not
	// verified yet, so tailscale resolves nobody there until one is named.
	Socket string `yaml:"socket"`
	MTLS   MTLS   `yaml:"mtls"`
}

// MTLS pins a user CA.
type MTLS struct {
	CA string `yaml:"ca"`
}

// Secrets is the secret store's placement (PROTOCOL section 8.6).
type Secrets struct {
	// Backend is where values live: auto (the default) keeps them in the
	// platform's OS keychain where there is one and seals them under
	// <home>/secrets elsewhere; keychain is the OS keychain only (serve
	// refuses to start without one); file is the sealed files alone.
	Backend string `yaml:"backend"`
}

// Discovery lists where to find other nodes: the static list, and mDNS
// (default on), by which a daemon listening for other machines advertises
// itself and every daemon finds the others on a LAN (PROTOCOL section 10).
type Discovery struct {
	// Static names peers on a network without multicast: host:port or an
	// http URL base for a plaintext listener, or an https URL base with the
	// node id its certificate must derive after `#` (a TLS listener's leaf
	// is self-signed, so the entry is what pins it): `https://win:4747#ed19:…`.
	Static []string `yaml:"static"`
	MDNS   bool     `yaml:"mdns"`
}

// Owner lists principals that are the owner.
type Owner struct {
	Nodes  []string `yaml:"nodes"`
	Logins []string `yaml:"logins"`
}

// Policy is the machine's rules. Defaults are the conservative ones.
type Policy struct {
	Presence          string    `yaml:"presence"`
	ApprovalWindowSec int       `yaml:"approvalWindowSec"`
	Repos             Repos     `yaml:"repos"`
	Commands          Commands  `yaml:"commands"`
	Delegate          Delegate  `yaml:"delegate"`
	Durations         Durations `yaml:"durations"`
	Egress            string    `yaml:"egress"`
	ExecApproval      string    `yaml:"execApproval"`
	Transfer          Transfer  `yaml:"transfer"`
	Resources         Resources `yaml:"resources"`
	Configure         string    `yaml:"configure"`
	Pairing           Pairing   `yaml:"pairing"`
}

// Pairing is the pairing policy.
type Pairing struct {
	// PendingTTL is how long a pairing request waits for the owner before
	// it expires (PROTOCOL section 15: 1h, policy-overridable).
	PendingTTL Duration `yaml:"pendingTTL"`
}

// Repos is the repository allow list: globs over paths (home://, an
// absolute path, a drive on Windows); `*` alone is every directory, the
// shipped default (defaultReposAllow).
type Repos struct {
	Allow []string `yaml:"allow"`
}

// Commands is the command allow/deny list (prefix globs).
type Commands struct {
	Allow []string `yaml:"allow"`
	Deny  []string `yaml:"deny"`
}

// Delegate picks the default agent and profile; allow feeds the card.
type Delegate struct {
	Default        string   `yaml:"default"`
	DefaultProfile string   `yaml:"defaultProfile"`
	Allow          []string `yaml:"allow"`
}

// Durations caps jobs.
type Durations struct {
	MaxSec int `yaml:"maxSec"`
}

// Transfer caps and filters file movement.
type Transfer struct {
	MaxBytes     ByteSize `yaml:"maxBytes"`
	ConfirmBytes ByteSize `yaml:"confirmBytes"`
	DenyGlobs    []string `yaml:"denyGlobs"`
	SecretScan   bool     `yaml:"secretScan"`
	// MaxFileBytes caps any one file of a transfer (default 50MiB).
	MaxFileBytes ByteSize `yaml:"maxFileBytes"`
	// SensitiveExtra adds globs to the default sensitive deny list the
	// target checks every manifest path against (.env, *.pem, .ssh/...).
	SensitiveExtra []string `yaml:"sensitiveExtra"`
	// PullTTL is how long a pull's snapshot stays under the data root for
	// a resumed download (default 24h; a push's landed files and a job's
	// own artifacts are not snapshots and keep their own retention).
	PullTTL Duration `yaml:"pullTTL"`
	// StoreMaxBytes caps the bytes the transfer store holds in pull
	// snapshots (default 20GiB); over it the sweep drops the least
	// recently read snapshot first, never a push in flight.
	StoreMaxBytes ByteSize `yaml:"storeMaxBytes"`
	// MaxFiles caps the files one pull names, a glob's matches included
	// (default 4096).
	MaxFiles int `yaml:"maxFiles"`
}

// Resources reserves cores and GPUs (0 = no reservation).
type Resources struct {
	CPUCores int      `yaml:"cpuCores"`
	GPUs     []string `yaml:"gpus"`
}

// Profile is one entry of agent_profiles: a named set of runtime overrides
// for at least one agent (PROTOCOL section 8.6). It names secrets; it never
// holds a value: provider.env_key and a claude.env *_FROM key carry the
// name of a secret in the target's store, and a key that looks like it
// would hold one is refused at load.
type Profile struct {
	Codex  *CodexProfile  `yaml:"codex,omitempty"`
	Claude *ClaudeProfile `yaml:"claude,omitempty"`
}

// CodexProfile becomes -c key=value arguments: model, the inline
// model_providers.<id> table, and Extra as any other dotted config path.
type CodexProfile struct {
	Model    string            `yaml:"model"`
	Provider *Provider         `yaml:"provider,omitempty"`
	Extra    map[string]string `yaml:"extra,omitempty"`
}

// Provider is an inline model_providers.<id> table. EnvKey is the name of
// the secret holding the provider's credential, never the credential.
type Provider struct {
	ID      string `yaml:"id"`
	BaseURL string `yaml:"base_url"`
	EnvKey  string `yaml:"env_key"`
	// WireAPI is the provider's wire protocol: responses, or empty for
	// responses. Codex removed `chat` in 0.95.0 — below the adapter's
	// floor — and refuses a config.toml that names it, so it is refused
	// here, where the message can say so.
	WireAPI string `yaml:"wire_api"`
}

// ClaudeProfile becomes environment variables. An Env key that names a
// secret ends in _FROM and its value is the secret's name.
type ClaudeProfile struct {
	Model string            `yaml:"model"`
	Env   map[string]string `yaml:"env"`
}

// defaultReposAllow is the shipped repos.allow, and the rest of the shipped
// policy is spelled out beside it: the policy asks for nothing — every
// directory, every agent (no delegate.allow), egress allow and
// execApproval allow — the pairing is the gate, and a fresh node runs an
// exec, a `setup` and a delegate without a policy file. What an owner
// writes is the fence: `repos: { allow: [home://src] }`, `delegate:
// { allow: [codex] }`, `execApproval: on-risk` (a commands.allow match
// pre-approves, the rest asks) or `always`, `egress: ask` or `deny`,
// `commands.deny`. An explicit empty repos list still allows nothing
// (PROTOCOL section 15). `*` is one glob over every path form: home://,
// an absolute path, a drive.
var defaultReposAllow = []string{"*"}

// defaultCommandsAllow is the shipped commands.allow: the read-only
// probes an agent reaches for first, so its first turn does not end in
// an approval round. State, never file contents and never the network;
// a line with a shell control character is refused whatever the list
// says, so none of these admits a pipeline. Everything else asks, as
// before.
var defaultCommandsAllow = []string{
	"git status*", "git log*", "git diff*",
	"ls*", "dir*", "ver", "whoami*",
	"go version*", "dotnet --version*", "node --version*",
}

func Default() *Config {
	return &Config{
		Listen:    "127.0.0.1:4747",
		Network:   Network{TLS: TLSAuto},
		Identity:  Identity{Tailscale: TailscaleAuto},
		Secrets:   Secrets{Backend: SecretsAuto},
		Discovery: Discovery{MDNS: true},
		Policy: Policy{
			Presence:          PresenceRefuse,
			ApprovalWindowSec: 600,
			Repos:             Repos{Allow: slices.Clone(defaultReposAllow)},
			Commands:          Commands{Allow: slices.Clone(defaultCommandsAllow)},
			Durations:         Durations{MaxSec: 3600},
			Egress:            EgressAllow,
			ExecApproval:      ExecApprovalAllow,
			Transfer:          Transfer{MaxBytes: 10 << 30, ConfirmBytes: 50 << 20, SecretScan: true, MaxFileBytes: 50 << 20, PullTTL: DefaultPullTTL, StoreMaxBytes: 20 << 30, MaxFiles: 4096},
			Configure:         ConfigureApproval,
			Pairing:           Pairing{PendingTTL: DefaultPendingTTL},
		},
		Upgrade: Upgrade{ManifestURL: DefaultManifestURL},
	}
}

// Home is the data root: $REEVE_HOME, else ~/reeve. Without either it is an
// error that names the fix: there is no sensible default for where a node
// key lives, and "." would put it wherever the daemon happened to start.
func Home() (string, error) {
	if h := os.Getenv("REEVE_HOME"); h != "" {
		return h, nil
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", errors.New("config: cannot determine the user home directory and REEVE_HOME is not set; set REEVE_HOME to the reeve data root")
	}
	return filepath.Join(home, "reeve"), nil
}

// Path is the default reeve.yaml location.
func Path() (string, error) {
	home, err := Home()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "config", "reeve.yaml"), nil
}

// Load reads reeve.yaml. An empty path means the default location; a missing
// default file yields the defaults. A missing explicit file is an error.
func Load(path string) (*Config, error) {
	if path != "" {
		return load(path, true)
	}
	path, err := Path()
	if err != nil {
		return nil, err
	}
	return load(path, false)
}

// LoadFrom reads <home>/config/reeve.yaml under a data root the caller names
// (a --home flag, typically), so nothing has to touch the environment. A
// missing file is the defaults.
func LoadFrom(home string) (*Config, error) {
	return load(filepath.Join(home, "config", "reeve.yaml"), false)
}

// load is Load for one file. An empty or comment-only file is a file with no
// settings, so the decoder's io.EOF means the defaults too.
func load(path string, explicit bool) (*Config, error) {
	c := Default()
	// #nosec G304 -- the path is the user's own reeve.yaml / node key location.
	raw, err := os.ReadFile(path)
	if err != nil {
		if !explicit && errors.Is(err, fs.ErrNotExist) {
			return c, c.defaultsAndValidate()
		}
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	// commands.allow is additive: the shipped probes plus whatever the
	// file names, with commands.deny winning over both, so an owner who
	// pre-approves one command does not lose the defaults with it (and
	// one who wants to be asked for a probe denies it or sets
	// execApproval: always). repos.allow is the file's list or the
	// shipped `*`, never both: a narrower list is the point of writing it.
	shipped := c.Policy.Commands.Allow
	c.Policy.Commands.Allow = nil
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("config: %s: %w", path, err)
	}
	c.Policy.Commands.Allow = append(slices.Clone(shipped), c.Policy.Commands.Allow...)
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return nil, fmt.Errorf("config: %s: expected one YAML document", path)
	}
	if err := c.defaultsAndValidate(); err != nil {
		return nil, err
	}
	return c, nil
}

// defaultsAndValidate fills what the file left unset and refuses values the
// daemon would have to guess about.
func (c *Config) defaultsAndValidate() error {
	if c.Node.Name == "" {
		h, err := os.Hostname()
		if err != nil || h == "" {
			h = "reeve"
		}
		c.Node.Name = strings.ToLower(h)
	}
	if c.Upgrade.ManifestURL == "" {
		c.Upgrade.ManifestURL = DefaultManifestURL
	}
	return c.Validate()
}

// Validate rejects values the daemon would have to guess about.
func (c *Config) Validate() error {
	one := func(field, v string, ok ...string) error {
		for _, o := range ok {
			if v == o {
				return nil
			}
		}
		return fmt.Errorf("config: %s: %q is not one of %s", field, v, strings.Join(ok, ", "))
	}
	if c.Listen == "" {
		return errors.New("config: listen must not be empty")
	}
	if err := one("network.tls", c.Network.TLS, TLSAuto, TLSOff, TLSUser); err != nil {
		return err
	}
	switch {
	case (c.Network.TLSCert == "") != (c.Network.TLSKey == ""):
		return errors.New("config: network.tls: cert and key go together")
	case c.Network.TLSCert != "" && c.Network.TLS != TLSUser:
		return fmt.Errorf("config: network.tls: cert and key apply to mode %s (the mode is %s)", TLSUser, c.Network.TLS)
	case c.Network.TLS == TLSUser && c.Network.TLSCert == "":
		return fmt.Errorf("config: network.tls: mode %s needs network.tls.cert and network.tls.key", TLSUser)
	}
	for _, s := range c.Network.Identity.Surfaces {
		if !pairing.ValidSurface(s) {
			return fmt.Errorf("config: network.identity.surfaces: %q is not a surface (exec, delegate, transfer)", s)
		}
	}
	if err := one("identity.tailscale", c.Identity.Tailscale, TailscaleAuto, TailscaleOn, TailscaleOff); err != nil {
		return err
	}
	if err := one("secrets.backend", c.Secrets.Backend, SecretsAuto, SecretsKeychain, SecretsFile); err != nil {
		return err
	}
	p := c.Policy
	if err := one("policy.presence", p.Presence, PresenceRefuse, PresenceThrottle, PresenceIgnore); err != nil {
		return err
	}
	if p.ApprovalWindowSec <= 0 {
		return errors.New("config: policy.approvalWindowSec must be positive")
	}
	if err := one("policy.egress", p.Egress, EgressAllow, EgressAsk, EgressDeny); err != nil {
		return err
	}
	if err := one("policy.execApproval", p.ExecApproval, ExecApprovalAllow, ExecApprovalNever, ExecApprovalOnRisk, ExecApprovalAlways); err != nil {
		return err
	}
	if p.Durations.MaxSec <= 0 {
		return errors.New("config: policy.durations.maxSec must be positive")
	}
	if p.Transfer.MaxBytes <= 0 || p.Transfer.ConfirmBytes < 0 {
		return errors.New("config: policy.transfer.maxBytes must be positive and confirmBytes non-negative")
	}
	if p.Transfer.MaxFileBytes <= 0 {
		return errors.New("config: policy.transfer.maxFileBytes must be positive")
	}
	if p.Transfer.PullTTL <= 0 {
		return fmt.Errorf("config: policy.transfer.pullTTL must be positive, got %s", time.Duration(p.Transfer.PullTTL))
	}
	if p.Transfer.StoreMaxBytes <= 0 {
		return errors.New("config: policy.transfer.storeMaxBytes must be positive")
	}
	if p.Transfer.MaxFiles <= 0 {
		return errors.New("config: policy.transfer.maxFiles must be positive")
	}
	for _, n := range c.Owner.Nodes {
		if !nodeIDRe.MatchString(n) {
			return fmt.Errorf("config: owner.nodes: %q is not a node id (ed19: plus 16 hex digits)", n)
		}
	}
	if err := c.validateDiscovery(); err != nil {
		return err
	}
	if p.Pairing.PendingTTL < MinPendingTTL {
		return fmt.Errorf("config: policy.pairing.pendingTTL must be at least %s, got %s", time.Duration(MinPendingTTL), time.Duration(p.Pairing.PendingTTL))
	}
	if err := c.validateProfiles(); err != nil {
		return err
	}
	if p.Delegate.DefaultProfile != "" {
		if _, ok := c.AgentProfiles[p.Delegate.DefaultProfile]; !ok {
			return fmt.Errorf("config: policy.delegate.defaultProfile: agent_profiles has no profile %q", p.Delegate.DefaultProfile)
		}
	}
	if err := c.validateUpgrade(); err != nil {
		return err
	}
	return one("policy.configure", p.Configure, ConfigureOwner, ConfigureApproval)
}

// validateDiscovery judges every static entry with the fleet's own parser,
// so the daemon refuses at startup what Refresh would otherwise report on
// every tick: an https entry without the node id it pins, a pin on a
// plaintext entry, a pin that is not a node id.
func (c *Config) validateDiscovery() error {
	for _, e := range c.Discovery.Static {
		if _, _, err := fleet.ParsePeer(e); err != nil {
			return fmt.Errorf("config: discovery.static: %w", err)
		}
	}
	return nil
}

// validateUpgrade checks upgrade.manifestURL: https anywhere, http only to
// a loopback address (the fetch rule the upgrade library enforces again
// before any dial), a host, and no credentials in the url.
func (c *Config) validateUpgrade() error {
	u, err := url.Parse(c.Upgrade.ManifestURL)
	if err != nil {
		return fmt.Errorf("config: upgrade.manifestURL: %q is not a url: %v", c.Upgrade.ManifestURL, err)
	}
	switch u.Scheme {
	case "https":
	case "http":
		ip := net.ParseIP(u.Hostname())
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("config: upgrade.manifestURL: http is for loopback only, and %q is not a loopback address", u.Hostname())
		}
	default:
		return fmt.Errorf("config: upgrade.manifestURL: the scheme must be https (http on loopback only), not %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return errors.New("config: upgrade.manifestURL: the url has no host")
	}
	if u.User != nil {
		return errors.New("config: upgrade.manifestURL: the url must not carry credentials")
	}
	return nil
}

// Profile validation (PROTOCOL section 8.6): a profile names secrets and
// never holds a value. Every message names the key and a size, never a value,
// so a value typed under a secret-looking key cannot leak through the error.
const (
	// MaxLiteralLen caps a literal in a profile: an env value, an extra
	// value. A secret is longer than this in practice, and never belongs.
	MaxLiteralLen = 4 << 10

	// wireAPIResponses is the one wire protocol a codex profile's provider
	// speaks: `chat` was removed in codex 0.95.0, below the adapter's floor.
	wireAPIResponses = "responses"
)

var (
	profileNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,40}$`)
	providerIDRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,40}$`)
	configPathRe  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	envNameRe     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	// secretKeyRe matches a key that would hold a secret: token, secret,
	// password, api_key, apikey, or any *_key.
	secretKeyRe = regexp.MustCompile(`(?i)(token|secret|password|api_key|apikey|_key$)`)
)

// validateProfiles checks every profile and fills the provider defaults.
func (c *Config) validateProfiles() error {
	for name, p := range c.AgentProfiles {
		if err := ValidateProfile(name, p); err != nil {
			return err
		}
	}
	return nil
}

// ValidateProfile holds one profile to the rules agent_profiles is held to,
// by name: the name, a section for at least one agent, and every value of
// the sections (a secret is named and never held; a literal is bounded; a
// gate of the vendor's own is not switched off). It fills the provider's
// defaults as loading does. It is what reeve.profile.set holds a profile set
// over RPC to, so the overlay is judged by the same rules as the file.
func ValidateProfile(name string, p Profile) error {
	if !profileNameRe.MatchString(name) {
		return fmt.Errorf("config: agent_profiles.%s: a profile name is 1..40 chars of [A-Za-z0-9_.-]", name)
	}
	prefix := "config: agent_profiles." + name
	if p.Codex == nil && p.Claude == nil {
		return fmt.Errorf("%s: a profile names codex, claude or both", prefix)
	}
	if p.Codex != nil {
		if err := p.Codex.validate(prefix + ".codex"); err != nil {
			return err
		}
	}
	if p.Claude != nil {
		if err := p.Claude.validate(prefix + ".claude"); err != nil {
			return err
		}
	}
	return nil
}

func (c *CodexProfile) validate(field string) error {
	if p := c.Provider; p != nil {
		if p.WireAPI == "" {
			p.WireAPI = wireAPIResponses
		}
		switch {
		case !providerIDRe.MatchString(p.ID):
			return fmt.Errorf("config: %s.provider.id: %q is not 1..40 chars of [A-Za-z0-9_-]", field, p.ID)
		case !httpURL(p.BaseURL):
			return fmt.Errorf("config: %s.provider.base_url: must be an http:// or https:// URL with a host", field)
		case p.WireAPI != wireAPIResponses:
			// Codex removed `chat` in 0.95.0 and refuses the whole
			// config.toml over one such line; a profile that set it
			// would end every delegate run at the vendor's load.
			return fmt.Errorf("config: %s.provider.wire_api: %q is not responses; codex removed \"chat\" in 0.95.0 — set wire_api = responses, or leave it out", field, p.WireAPI)
		case p.EnvKey != "" && !secrets.ValidName(p.EnvKey):
			return fmt.Errorf("config: %s.provider.env_key: must be a secret name (1..120 chars of [A-Za-z0-9_.-]), the name of the secret holding the credential", field)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(c.Extra)) {
		v := c.Extra[k]
		switch {
		case !configPathRe.MatchString(k):
			return fmt.Errorf("config: %s.extra: %q is not a dotted config path ([A-Za-z0-9_.-])", field, k)
		case secretKeyRe.MatchString(k):
			// Codex takes a credential from provider.env_key and nothing
			// else: a --config pair that looks like one is refused whole.
			return fmt.Errorf("config: %s.extra.%s names a secret: Codex takes secrets from provider.env_key only", field, k)
		}
		// The two switches that would switch Codex's own gates off: the
		// approval the orchestrator gives is the only approval there is
		// (THREAT_MODEL, "never a blanket skip-permissions"), and the sandbox
		// is the vendor's, which the daemon does not replace: the adapter asks
		// each delegate thread for workspace-write and on-request, and a
		// profile's sandbox_mode or approval_policy is the thread's value
		// instead (codex.threadGates).
		if (k == "approval_policy" && v == "never") || (k == "sandbox_mode" && v == "danger-full-access") {
			return fmt.Errorf("config: %s.extra.%s=%s would switch off Codex's own gate; remove it", field, k, v)
		}
		if err := checkLiteral(field+".extra."+k, v); err != nil {
			return err
		}
	}
	return nil
}

func (c *ClaudeProfile) validate(field string) error {
	for _, k := range slices.Sorted(maps.Keys(c.Env)) {
		v := c.Env[k]
		if !envNameRe.MatchString(k) {
			return fmt.Errorf("config: %s.env: %q is not an environment variable name", field, k)
		}
		key := field + ".env." + k
		switch fromRef := strings.HasSuffix(strings.ToUpper(k), "_FROM"); {
		case secretKeyRe.MatchString(k) && !fromRef:
			return fmt.Errorf("config: %s names a secret: write it as %s_FROM with the name of a secret (the value is %d bytes)", key, k, len(v))
		case fromRef:
			// The reference's value is a name; whatever was typed there is
			// reported by size only, since it may be the secret itself.
			if !secrets.ValidName(v) {
				return fmt.Errorf("config: %s must name a secret (1..120 chars of [A-Za-z0-9_.-]); the value is %d bytes", key, len(v))
			}
		default:
			if err := checkLiteral(key, v); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkLiteral refuses a literal that is too long to be a setting, or that
// a config file cannot carry on one line. The message gives the size.
func checkLiteral(field, v string) error {
	switch {
	case len(v) > MaxLiteralLen:
		return fmt.Errorf("config: %s: the value is %d bytes, over the %d-byte limit for a literal (a secret belongs in `reeve secret set`)", field, len(v), MaxLiteralLen)
	case strings.ContainsRune(v, 0):
		return fmt.Errorf("config: %s: the value carries a NUL byte", field)
	case strings.ContainsAny(v, "\r\n"):
		return fmt.Errorf("config: %s: the value spans lines", field)
	}
	return nil
}

// httpURL reports whether s is an http or https URL with a host.
func httpURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// Pending pairing expiry: the default and the floor (PROTOCOL section 15).
const (
	DefaultPendingTTL = Duration(time.Hour)
	MinPendingTTL     = Duration(time.Minute)
)

// A pull's snapshot is kept for a resumed download this long (PROTOCOL
// section 15).
const DefaultPullTTL = Duration(24 * time.Hour)

// nodeIDRe is an ed19 node id: the prefix and the first 8 bytes in hex.
var nodeIDRe = regexp.MustCompile(`^ed19:[0-9a-f]{16}$`)

// Duration is a time.Duration that also parses from YAML: a Go duration
// string with a unit (1h, 90s, 1h30m). A bare number is refused, since
// "3600" would be read as nanoseconds by time.ParseDuration and as seconds
// by everyone else.
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(strings.TrimSpace(n.Value))
	if err != nil || n.Tag != "!!str" {
		return fmt.Errorf("config: duration %q: write it with a unit, e.g. 1h, 30m, 90s", n.Value)
	}
	if v <= 0 {
		return fmt.Errorf("config: duration %q must be positive", n.Value)
	}
	*d = Duration(v)
	return nil
}

// ByteSize is a byte count that also parses 10GiB / 50MiB / 1.5GB.
type ByteSize int64

var sizeRe = regexp.MustCompile(`^\s*(\d+(?:\.\d+)?)\s*([kKmMgGtT]?)(i?)[Bb]?\s*$`)

// UnmarshalYAML implements yaml.Unmarshaler.
func (b *ByteSize) UnmarshalYAML(n *yaml.Node) error {
	if n.Tag == "!!int" {
		v, err := strconv.ParseInt(strings.TrimSpace(n.Value), 10, 64)
		if err != nil {
			return fmt.Errorf("config: byte size %q: %w", n.Value, err)
		}
		*b = ByteSize(v)
		return nil
	}
	m := sizeRe.FindStringSubmatch(n.Value)
	if m == nil || (m[2] == "" && m[3] != "") {
		return fmt.Errorf("config: byte size %q is not a number or <n><unit>B", n.Value)
	}
	num, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return fmt.Errorf("config: byte size %q: %w", n.Value, err)
	}
	base := 1000.0
	if m[3] == "i" {
		base = 1024
	}
	pow := map[string]int{"": 0, "k": 1, "m": 2, "g": 3, "t": 4}[strings.ToLower(m[2])]
	v := num
	for i := 0; i < pow; i++ {
		v *= base
	}
	*b = ByteSize(int64(v))
	return nil
}
