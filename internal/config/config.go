// Package config loads reeve.yaml strictly: an unknown key is an error, not a
// silently ignored wish. It also resolves the data root (~/reeve, REEVE_HOME
// override).
//
// Pairing (PROTOCOL section 8.8) has two keys here. owner.nodes lists the
// node ids (ed19:<16 hex>) that are owners of this machine besides the
// local control socket: a pairing with one of them is an owner whatever
// the approval said. policy.pairing.pendingTTL is how long a pairing
// request waits for the owner before it expires (1h; below 1m is an error).
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Enums. Values are spelled out in the docs; accept nothing else.
const (
	ExecApprovalNever  = "never"
	ExecApprovalOnRisk = "on-risk"
	ExecApprovalAlways = "always"

	ConfigureOwner    = "owner"
	ConfigureApproval = "approval"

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
)

// Config is reeve.yaml.
type Config struct {
	Node Node `yaml:"node"`
	// Listen is where the daemon accepts connections. The default is
	// loopback only: TLS does not exist until M2 and an untrusted network
	// must not see plaintext, so serve refuses ":4747" (every interface)
	// unless network.trusted is true.
	Listen        string                  `yaml:"listen"`
	Network       Network                 `yaml:"network"`
	Identity      Identity                `yaml:"identity"`
	Discovery     Discovery               `yaml:"discovery"`
	Owner         Owner                   `yaml:"owner"`
	Policy        Policy                  `yaml:"policy"`
	AgentProfiles map[string]AgentProfile `yaml:"agent_profiles"`
}

// Node names this machine on cards.
type Node struct {
	Name string `yaml:"name"`
}

// Network says what the listener may assume about its surroundings.
type Network struct {
	Trusted bool   `yaml:"trusted"`
	TLS     string `yaml:"tls"`
}

// Identity selects network-identity sources (PROTOCOL section 3).
type Identity struct {
	Tailscale string `yaml:"tailscale"`
	MTLS      MTLS   `yaml:"mtls"`
}

// MTLS pins a user CA.
type MTLS struct {
	CA string `yaml:"ca"`
}

// Discovery lists where to find other nodes.
type Discovery struct {
	Static         []string `yaml:"static"`
	MDNS           bool     `yaml:"mdns"`
	TailscalePeers bool     `yaml:"tailscale-peers"`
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

// Repos is the repository allow list (globs under home://).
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
}

// Resources reserves cores and GPUs (0 = no reservation).
type Resources struct {
	CPUCores int      `yaml:"cpuCores"`
	GPUs     []string `yaml:"gpus"`
}

// AgentProfile is a named set of runtime overrides. It names secrets, never values.
type AgentProfile struct {
	Codex  *CodexProfile  `yaml:"codex,omitempty"`
	Claude *ClaudeProfile `yaml:"claude,omitempty"`
}

// CodexProfile becomes -c key=value arguments.
type CodexProfile struct {
	Model           string            `yaml:"model"`
	ReasoningEffort string            `yaml:"reasoning_effort"`
	Provider        *Provider         `yaml:"provider,omitempty"`
	Config          map[string]string `yaml:"config,omitempty"`
}

// Provider is an inline model_providers.<id> table.
type Provider struct {
	ID      string `yaml:"id"`
	BaseURL string `yaml:"base_url"`
	EnvKey  string `yaml:"env_key"`
	WireAPI string `yaml:"wire_api"`
}

// ClaudeProfile becomes environment variables.
type ClaudeProfile struct {
	Model string            `yaml:"model"`
	Env   map[string]string `yaml:"env"`
}

// Default is the documented default configuration.
func Default() *Config {
	return &Config{
		Listen:    "127.0.0.1:4747",
		Network:   Network{TLS: TLSAuto},
		Identity:  Identity{Tailscale: TailscaleAuto},
		Discovery: Discovery{MDNS: true},
		Policy: Policy{
			Presence:          PresenceRefuse,
			ApprovalWindowSec: 600,
			Durations:         Durations{MaxSec: 3600},
			Egress:            EgressAsk,
			ExecApproval:      ExecApprovalOnRisk,
			Transfer:          Transfer{MaxBytes: 10 << 30, ConfirmBytes: 50 << 20, SecretScan: true},
			Configure:         ConfigureApproval,
			Pairing:           Pairing{PendingTTL: DefaultPendingTTL},
		},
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
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("config: %s: %w", path, err)
	}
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
	if err := one("identity.tailscale", c.Identity.Tailscale, TailscaleAuto, TailscaleOn, TailscaleOff); err != nil {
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
	if err := one("policy.execApproval", p.ExecApproval, ExecApprovalNever, ExecApprovalOnRisk, ExecApprovalAlways); err != nil {
		return err
	}
	if p.Durations.MaxSec <= 0 {
		return errors.New("config: policy.durations.maxSec must be positive")
	}
	if p.Transfer.MaxBytes <= 0 || p.Transfer.ConfirmBytes < 0 {
		return errors.New("config: policy.transfer.maxBytes must be positive and confirmBytes non-negative")
	}
	for _, n := range c.Owner.Nodes {
		if !nodeIDRe.MatchString(n) {
			return fmt.Errorf("config: owner.nodes: %q is not a node id (ed19: plus 16 hex digits)", n)
		}
	}
	if p.Pairing.PendingTTL < MinPendingTTL {
		return fmt.Errorf("config: policy.pairing.pendingTTL must be at least %s, got %s", time.Duration(MinPendingTTL), time.Duration(p.Pairing.PendingTTL))
	}
	return one("policy.configure", p.Configure, ConfigureOwner, ConfigureApproval)
}

// Pending pairing expiry: the default and the floor (PROTOCOL section 15).
const (
	DefaultPendingTTL = Duration(time.Hour)
	MinPendingTTL     = Duration(time.Minute)
)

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
