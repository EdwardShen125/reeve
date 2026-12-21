// Package wire holds the on-the-wire types, the JSON-RPC 2.0 codec and the
// canonical hashing recipes. It imports nothing internal and does no I/O.
package wire

import (
	"encoding/json"
	"fmt"
	"time"
)

// ProtocolVersion is the value of the Reeve-Protocol-Version header.
const ProtocolVersion = "1"

// CardSchema is the schema field of every card.
const CardSchema = "reeve.card/v1"

// CardExtensionURI is a placeholder until the extension is published (PROTOCOL section 18).
const CardExtensionURI = "https://reeve.dev/ext/card/v1"

// CardTTL is how long a card's facts are trusted (PROTOCOL section 15).
const CardTTL = 60 * time.Second

// Operations.
const (
	OpExec          = "exec"
	OpDelegate      = "delegate"
	OpTransferPush  = "transfer.push"
	OpTransferPull  = "transfer.pull"
	OpTransferFetch = "transfer.fetch"
	OpSetup         = "setup"
	OpConfigure     = "agent.configure"
	OpLogin         = "agent.login"
	OpUpgrade       = "upgrade"
)

// Job states: the A2A TaskState names (PROTOCOL section 6). submitted is the
// only entry state; completed, failed, canceled and rejected are terminal and
// immutable. input-required and auth-required are paused, waiting for the
// orchestrator; working is the rest.
//
// Phases are not states. Job.Phase carries the finer progress inside working:
// syncing, running, finalizing.
const (
	JobSubmitted     = "submitted"
	JobWorking       = "working"
	JobInputRequired = "input-required"
	JobAuthRequired  = "auth-required"
	JobCompleted     = "completed"
	JobFailed        = "failed"
	JobCanceled      = "canceled" // one l: the A2A spelling
	JobRejected      = "rejected"
)

// Event kinds. Every kind is namespaced; no bare names.
const (
	EvJobPhase          = "dev.reeve/evt/job.phase"
	EvSyncProgress      = "dev.reeve/evt/sync.progress"
	EvAgentMessage      = "dev.reeve/evt/agent.message"
	EvToolCall          = "dev.reeve/evt/tool.call"
	EvToolResult        = "dev.reeve/evt/tool.result"
	EvFileEdit          = "dev.reeve/evt/file.edit"
	EvApprovalRequested = "dev.reeve/evt/approval.requested"
	EvApprovalResolved  = "dev.reeve/evt/approval.resolved"
	EvArtifactCreated   = "dev.reeve/evt/artifact.created"
	EvUsageReport       = "dev.reeve/evt/usage.report"
	EvLogLine           = "dev.reeve/evt/log.line"
	EvAuthRequired      = "dev.reeve/evt/auth.required"
)

// Approval outcomes (PROTOCOL section 5): the human either picked one of the
// offered options or the request was cancelled. allow and deny are not
// outcomes; they are option kinds.
const (
	ApprovalSelected  = "selected"
	ApprovalCancelled = "cancelled"
)

// Approval option kinds, the ACP PermissionOptionKind values. The *_always
// kinds are remembered for the same plan hash inside the same job only.
const (
	ApprovalKindAllowOnce    = "allow_once"
	ApprovalKindAllowAlways  = "allow_always"
	ApprovalKindRejectOnce   = "reject_once"
	ApprovalKindRejectAlways = "reject_always"
)

// Subject is who is asking.
type Subject struct {
	Subject string `json:"subject"`
	Kind    string `json:"kind"`
	Name    string `json:"name,omitempty"`
}

// Capability is one line of the "what this machine can do" list.
//
// profile, model and endpoint follow the tier rule (PROTOCOL section 5): on
// an owner's card the three keys are present, null for a default; on every
// other tier they are absent. facts says the keys are on the wire even when
// empty: the daemon sets it for the owner's card (WithFacts) and
// UnmarshalJSON sets it when the wire carried any of them, so a decoded
// card marshals back to exactly what was signed, on either tier.
type Capability struct {
	ID       string `json:"id"`
	Version  string `json:"version,omitempty"`
	Status   string `json:"status"`
	Auth     string `json:"auth,omitempty"`
	Detail   string `json:"detail,omitempty"`
	Profile  string `json:"profile,omitempty"`
	Model    string `json:"model,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	facts    bool
}

// WithFacts returns c with profile, model and endpoint present on the wire,
// null when empty: the owner's shape.
func (c Capability) WithFacts() Capability { c.facts = true; return c }

// WithoutFacts is the other tiers' shape: an empty fact is absent.
func (c Capability) WithoutFacts() Capability { c.facts = false; return c }

// MarshalJSON writes the record, the three facts last, as null when facts
// is set and the value is empty.
func (c Capability) MarshalJSON() ([]byte, error) {
	type plain Capability
	p := plain(c)
	if !c.facts {
		return json.Marshal(p)
	}
	p.Profile, p.Model, p.Endpoint = "", "", ""
	return factsJSON(p, c.Profile, c.Model, c.Endpoint)
}

// UnmarshalJSON reads the record and remembers whether the wire carried the
// facts, so what was decoded marshals back unchanged.
func (c *Capability) UnmarshalJSON(raw []byte) error {
	type plain Capability
	var p plain
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	*c = Capability(p)
	c.facts = hasAnyKey(raw, "profile", "model", "endpoint")
	return nil
}

// GPU is a discrete GPU if the machine has one.
type GPU struct {
	Name    string `json:"name"`
	VRAMGiB int    `json:"vramGiB"`
	InUse   bool   `json:"inUse"`
}

// CPU is the processor summary.
type CPU struct {
	Model string `json:"model,omitempty"`
	Cores int    `json:"cores"`
}

// Presence is whether a human is at the keyboard.
type Presence struct {
	State   string `json:"state"`
	IdleSec int    `json:"idleSec,omitempty"`
}

// Load is the sampled load at probe time. MemUsed is nil when it was not
// measured: an unknown is never sent as 0, which reads as an empty machine.
type Load struct {
	CPU1m   float64  `json:"cpu1m"`
	MemUsed *float64 `json:"memUsed,omitempty"`
}

// Link is how the prober reached the machine.
type Link struct {
	Kind  string `json:"kind"`
	RTTms *int   `json:"rttMs,omitempty"`
}

// CardPolicy is the machine's rules, facts the orchestrator reads.
type CardPolicy struct {
	Exec             bool     `json:"exec"`
	Delegate         []string `json:"delegate"`
	TransferMaxBytes int64    `json:"transferMaxBytes"`
}

// AgentInfo is a coding agent installed on the machine. provider is who
// the agent talks to as its own configuration names it (codex's
// model_provider, Claude Code's apiProvider), absent when Detect could
// not tell. profile, model and endpoint follow the tier rule described on
// Capability: present, null for a default, on an owner's card (WithFacts);
// absent on every other tier.
type AgentInfo struct {
	Name     string `json:"name"`
	Version  string `json:"version,omitempty"`
	Auth     string `json:"auth"`
	Provider string `json:"provider,omitempty"`
	Profile  string `json:"profile,omitempty"`
	Model    string `json:"model,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	facts    bool
}

// WithFacts returns a with profile, model and endpoint present on the wire,
// null when empty: the owner's shape.
func (a AgentInfo) WithFacts() AgentInfo { a.facts = true; return a }

// WithoutFacts is the other tiers' shape: an empty fact is absent.
func (a AgentInfo) WithoutFacts() AgentInfo { a.facts = false; return a }

// MarshalJSON writes the entry, the three facts last, as null when facts is
// set and the value is empty.
func (a AgentInfo) MarshalJSON() ([]byte, error) {
	type plain AgentInfo
	p := plain(a)
	if !a.facts {
		return json.Marshal(p)
	}
	p.Profile, p.Model, p.Endpoint = "", "", ""
	return factsJSON(p, a.Profile, a.Model, a.Endpoint)
}

// UnmarshalJSON reads the entry and remembers whether the wire carried the
// facts, so what was decoded marshals back unchanged.
func (a *AgentInfo) UnmarshalJSON(raw []byte) error {
	type plain AgentInfo
	var p plain
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	*a = AgentInfo(p)
	a.facts = hasAnyKey(raw, "profile", "model", "endpoint")
	return nil
}

// factsJSON is the owner's shape of Capability and AgentInfo: record is the
// value without its methods and without the three facts, which are written
// after it in order, null when empty, so the owner's card carries the keys
// whatever their values and a decoded card marshals back to the bytes it
// was signed over.
func factsJSON(record any, profile, model, endpoint string) ([]byte, error) {
	b, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	if len(b) < 2 || b[len(b)-1] != '}' {
		return nil, fmt.Errorf("wire: facts: not a JSON object: %s", b)
	}
	b = b[:len(b)-1]
	keys := [3]string{"profile", "model", "endpoint"}
	for i, v := range [3]string{profile, model, endpoint} {
		fact, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		if v == "" {
			fact = []byte("null")
		}
		b = append(b, `,"`+keys[i]+`":`...)
		b = append(b, fact...)
	}
	return append(b, '}'), nil
}

// hasAnyKey reports whether the JSON object raw carries any of keys.
func hasAnyKey(raw []byte, keys ...string) bool {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return false
	}
	for _, k := range keys {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

// Signature covers the card without sig and stale: sig = Ed25519(nodeKey,
// DigestBytes(card without sig and stale)), the 32 bytes of
// sha256(JCS(card without sig and stale)). stale is a serving hint set after
// signing, so it must stay outside the signature.
type Signature struct {
	Alg   string `json:"alg"`
	KeyID string `json:"keyId"`
	Value string `json:"value"`
}

// Card is the signed machine description (PROTOCOL section 5).
type Card struct {
	Schema       string            `json:"schema"`
	NodeID       string            `json:"nodeId"`
	Name         string            `json:"name"`
	OS           string            `json:"os"`
	Arch         string            `json:"arch"`
	Shell        string            `json:"shell"`
	CPU          CPU               `json:"cpu"`
	MemGiB       int               `json:"memGiB"`
	GPUs         []GPU             `json:"gpus"`
	Capabilities []Capability      `json:"capabilities"`
	Toolchains   map[string]string `json:"toolchains"`
	Agents       []AgentInfo       `json:"agents"`
	Presence     Presence          `json:"presence"`
	Load         Load              `json:"load"`
	Link         Link              `json:"link"`
	Policy       CardPolicy        `json:"policy"`
	ProbedAt     time.Time         `json:"probedAt"`
	ExpiresAt    time.Time         `json:"expiresAt"`
	// Leases are the resources this node holds for a principal until
	// each one's expiresAt (PROTOCOL section 10): what and until when,
	// never who. Absent when none, so every card signed before leases
	// keeps its digest. Placements read them as the filter field
	// `leases`; a change re-signs the card at once.
	Leases  []Lease    `json:"leases,omitempty"`
	Stale   bool       `json:"stale"`
	Trimmed bool       `json:"trimmed"`
	Sig     *Signature `json:"sig"`
}

// Lease is one resource (gpu:0, display) held until ExpiresAt, RFC 3339
// UTC to the second. Advisory and per node; the holder's identity is
// never on the card.
type Lease struct {
	Resource  string    `json:"resource"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// Digest is the hash a signature covers: the card without its sig and with
// stale cleared, as the "sha256:<hex>" string. stale is a serving hint set
// after signing, so it must stay outside the signature. DigestBytes returns
// the same digest as the 32 bytes a signature is made over.
func (c Card) Digest() (string, error) {
	c.Sig, c.Stale = nil, false
	return Hash(c)
}

// TrimmedCard is the projection for a caller with neither a pairing nor a
// recognized network identity (PROTOCOL section 5): schema, nodeId, name, os,
// presence.state collapsed to busy | unavailable (active is busy, everything
// else unavailable) and trimmed:true, nothing else. It is never signed and
// never carries profile, model or endpoint. It is its own type, with no
// zero-valued Card fields to leak, so the key set is exact on the wire.
type TrimmedCard struct {
	Schema   string   `json:"schema"`
	NodeID   string   `json:"nodeId"`
	Name     string   `json:"name"`
	OS       string   `json:"os"`
	Presence Presence `json:"presence"`
	Trimmed  bool     `json:"trimmed"`
}

// Condition is one filter comparison.
type Condition struct {
	Field string          `json:"field"`
	Op    string          `json:"op"`
	Value json.RawMessage `json:"value,omitempty"`
}

// Filter is the structured selector; an empty filter matches nothing.
type Filter struct {
	All []Condition `json:"all"`
	Any []Condition `json:"any,omitempty"`
}

// ExecPlan is a command to run.
type ExecPlan struct {
	Cmd        string            `json:"cmd"`
	Cwd        string            `json:"cwd,omitempty"`
	Env        map[string]string `json:"env,omitempty"`
	TimeoutSec int               `json:"timeoutSec,omitempty"`
	Egress     bool              `json:"egress,omitempty"`
	Stdin      *string           `json:"stdin,omitempty"`
	// Shell hands the line to the platform shell whole (cmd.exe on
	// Windows, /bin/sh elsewhere) instead of splitting it into words with
	// no shell: the shell's builtins, pipes and && are then the shell's
	// to parse. Off by default, so the hash of every plan before it is
	// unchanged.
	Shell bool `json:"shell,omitempty"`
}

// DelegatePlan is a task for the agent installed on the target.
type DelegatePlan struct {
	Agent     string `json:"agent"`
	Task      string `json:"task"`
	Repo      string `json:"repo,omitempty"`
	Sync      string `json:"sync,omitempty"`
	SessionID string `json:"sessionId,omitempty"`
	Profile   string `json:"profile,omitempty"`
}

// TransferRef is a manifest referenced by a plan.
type TransferRef struct {
	ManifestHash string `json:"manifestHash"`
	Direction    string `json:"direction"`
}

// TransferPlan is a file transfer a plan describes: where a push lands
// (Dest, a home:// root), what a pull reads (Paths, home:// paths), or what
// a fetch downloads (URL to Dest, the bytes hashing to SHA256). Direction
// is the plan's own op (transfer.push | transfer.pull | transfer.fetch).
type TransferPlan struct {
	Direction string   `json:"direction"`
	Dest      string   `json:"dest,omitempty"`
	Paths     []string `json:"paths,omitempty"`
	URL       string   `json:"url,omitempty"`
	SHA256    string   `json:"sha256,omitempty"`
}

// Plan is what an operation will do, hashed before approval.
type Plan struct {
	PlanID        string        `json:"planId"`
	Hash          string        `json:"hash"`
	Op            string        `json:"op"`
	Target        string        `json:"target"`
	Exec          *ExecPlan     `json:"exec,omitempty"`
	Delegate      *DelegatePlan `json:"delegate,omitempty"`
	Transfer      *TransferPlan `json:"transfer,omitempty"`
	Transfers     []TransferRef `json:"transfers,omitempty"`
	NeedsApproval bool          `json:"needsApproval"`
	ApprovalKinds []string      `json:"approvalKinds,omitempty"`
	TimeoutSec    int           `json:"timeoutSec,omitempty"`
	// Summary and Detail are the plan in a human's words (PROTOCOL section
	// 8.7): an install plan names the agent and the platform, and the
	// installers considered. They are signed content, inside the hash.
	Summary string `json:"summary,omitempty"`
	Detail  string `json:"detail,omitempty"`
	// Setup marks an exec plan as an agent install (section 8.7): the
	// agent the installer sets up, which the daemon re-probes once the job
	// ends. Nil on every other plan.
	Setup *SetupPlan `json:"setup,omitempty"`
	// Upgrade is a self-update (section 8.9): the release the daemon
	// would move to, with everything the run needs, so the hash covers
	// it. Nil on every other plan.
	Upgrade *UpgradePlan `json:"upgrade,omitempty"`
}

// SetupPlan is the install an exec plan carries beyond its command: the
// agent, as a delegate plan spells it.
type SetupPlan struct {
	Agent string `json:"agent"`
}

// UpgradePlan is a self-update (PROTOCOL section 8.9): the version the
// new binary prints, the asset for this OS and architecture, the hash of
// the signed manifest it was taken from (sha256:<hex> of the exact
// bytes), and the binary the asset replaces, as its real path. The
// signature itself is not carried: the manifest is fetched and verified
// again under the pinned key at run, and must hash to ManifestHash.
type UpgradePlan struct {
	Version      string       `json:"version"`
	Asset        ReleaseAsset `json:"asset"`
	ManifestHash string       `json:"manifestHash"`
	Binary       string       `json:"binary"`
}

// ReleaseAsset is one archive of a release (the manifest's entry for one
// os/arch): its name, where it is downloaded from, the sha256 of the
// archive as 64 hex digits and its size in bytes.
type ReleaseAsset struct {
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	Name   string `json:"name"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// UpgradePrepareParams is reeve.upgrade.prepare's (PROTOCOL section 8.9):
// the node, which must be this one, and the version wanted; empty takes
// whatever the manifest publishes, the latest.
type UpgradePrepareParams struct {
	Target  string `json:"target,omitempty"`
	Version string `json:"version,omitempty"`
}

// UpgradeRunParams is reeve.upgrade.run's: the plan prepared already.
type UpgradeRunParams struct {
	PlanID string `json:"planId"`
}

// UpgradeRollbackParams is reeve.upgrade.rollback's: the node, this one.
type UpgradeRollbackParams struct {
	Target string `json:"target,omitempty"`
}

// UpgradeRollbackResult is what rollback answers: the binary put back,
// where the previous one had been kept, and that the daemon is restarting
// as it (the answer goes out first).
type UpgradeRollbackResult struct {
	Binary     string `json:"binary"`
	Previous   string `json:"previous"`
	Restarting bool   `json:"restarting"`
}

// AuthRequiredPayload is the payload of auth.required (PROTOCOL section
// 8.7): a vendor login the human completes from any device. The URL and
// the one-time code are what the vendor's CLI printed; Prompt says what to
// do with them; ExpiresInSec is how long the code is good for, 0 when the
// CLI did not say.
type AuthRequiredPayload struct {
	Agent        string `json:"agent"`
	URL          string `json:"url"`
	Code         string `json:"code,omitempty"`
	Prompt       string `json:"prompt,omitempty"`
	ExpiresInSec int    `json:"expiresInSec,omitempty"`
}

// Digest is the hash an approval binds to: the plan without planId and hash.
func (p Plan) Digest() (string, error) {
	p.PlanID, p.Hash = "", ""
	return Hash(p)
}

// Artifact is a file the job produced, addressed by content.
type Artifact struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// JobResult is the summary hung on the job in a terminal state.
type JobResult struct {
	BaseCommit   string `json:"baseCommit,omitempty"`
	HeadCommit   string `json:"headCommit,omitempty"`
	Diffstat     string `json:"diffstat,omitempty"`
	FinalMessage string `json:"finalMessage,omitempty"`

	// ExitCode, DurationMs, StdoutTail, StderrTail, Reason, Rule and
	// Detail are an exec job's terminal summary, the job.phase payload
	// of its terminal event (PROTOCOL section 4), on the record so a
	// client that reads the job after the fact holds it without paging
	// events: the exit code and duration when a process ran, the reason
	// — and the rule and detail of a policy denial — when it did not.
	ExitCode   *int   `json:"exitCode,omitempty"`
	DurationMs *int64 `json:"durationMs,omitempty"`
	StdoutTail string `json:"stdoutTail,omitempty"`
	StderrTail string `json:"stderrTail,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Rule       string `json:"rule,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

// Usage is what the delegate cost.
type Usage struct {
	InputTokens  int      `json:"inputTokens"`
	OutputTokens int      `json:"outputTokens"`
	CostUSD      *float64 `json:"costUsd,omitempty"`
}

// Job is one unit of work on one target.
type Job struct {
	JobID      string           `json:"jobId"`
	ContextID  string           `json:"contextId,omitempty"`
	Target     string           `json:"target"`
	Op         string           `json:"op"`
	PlanID     string           `json:"planId"`
	State      string           `json:"state"`
	Phase      string           `json:"phase,omitempty"`
	Principal  string           `json:"principal"`
	OnBehalfOf *Subject         `json:"onBehalfOf,omitempty"`
	SessionID  string           `json:"sessionId,omitempty"`
	CreatedAt  time.Time        `json:"createdAt"`
	UpdatedAt  time.Time        `json:"updatedAt"`
	Deadline   time.Time        `json:"deadline,omitempty"`
	Result     *JobResult       `json:"result,omitempty"`
	Usage      *Usage           `json:"usage,omitempty"`
	Artifacts  []Artifact       `json:"artifacts,omitempty"`
	History    []map[string]any `json:"history,omitempty"`
	LastSeq    uint64           `json:"lastEventSeq"`
}

// Event is one line of the job's story.
type Event struct {
	Seq     uint64          `json:"seq"`
	TS      time.Time       `json:"ts"`
	Kind    string          `json:"kind"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// ApprovalOption is one button on a permission request (ACP permission options).
type ApprovalOption struct {
	OptionID string `json:"optionId"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
}

// ApprovalRequest is what the human sees.
type ApprovalRequest struct {
	RequestID   string           `json:"requestId"`
	Kind        string           `json:"kind"`
	PlanID      string           `json:"planId,omitempty"`
	Title       string           `json:"title"`
	Description string           `json:"description,omitempty"`
	Subject     json.RawMessage  `json:"subject,omitempty"`
	Options     []ApprovalOption `json:"options,omitempty"`
}

// ApprovalOutcome is what the human answered.
type ApprovalOutcome struct {
	Outcome  string `json:"outcome"`
	OptionID string `json:"optionId,omitempty"`
}

// ManifestFile is one entry of a transfer manifest. Mode is the integer a
// JSON number can carry (420 is 0644); 0 means the mode was not recorded and
// is omitted rather than sent as a real mode.
type ManifestFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	Mode   int    `json:"mode,omitempty"`
}

// Chunk is a contiguous run of files sent as one unit.
type Chunk struct {
	Index      int    `json:"index"`
	Offset     int64  `json:"offset"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256"`
	Compressed bool   `json:"compressed"`
}

// Excluded is a file the manifest refused to carry.
type Excluded struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Manifest is sent before any byte (PROTOCOL section 8.4).
type Manifest struct {
	ManifestHash string         `json:"manifestHash"`
	Root         string         `json:"root"`
	Files        []ManifestFile `json:"files"`
	Chunks       []Chunk        `json:"chunks,omitempty"`
	TotalBytes   int64          `json:"totalBytes"`
	ChunkSize    int            `json:"chunkSize"`
	Excluded     []Excluded     `json:"excluded,omitempty"`
}

// Meta is the _meta object every params may carry.
type Meta struct {
	TimeoutSec int      `json:"timeoutSec,omitempty"`
	OnBehalfOf *Subject `json:"onBehalfOf,omitempty"`
}

// HelloParams is the first call any client makes.
type HelloParams struct {
	ProtocolVersion string         `json:"protocolVersion"`
	ClientInfo      map[string]any `json:"clientInfo,omitempty"`
	Meta            Meta           `json:"_meta,omitempty"`
}

// HelloResult is what reeve.hello returns.
type HelloResult struct {
	ServerInfo   ServerInfo `json:"serverInfo"`
	Principal    Principal  `json:"principal"`
	Capabilities []string   `json:"capabilities"`
}

// ServerInfo names the daemon. Methods lists the RPC methods this daemon
// answers. It is not the same list as hello.capabilities: capabilities is the
// fixed vocabulary from PROTOCOL section 3 (mcp.tasks, mcp.mrtr,
// transfer.chunks, resources.artifacts, a2a.face), which names features, not
// methods.
type ServerInfo struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	NodeID  string   `json:"nodeId"`
	Methods []string `json:"methods,omitempty"`
}

// Principal is the resolved caller identity (PROTOCOL section 3). Surfaces
// are what a paired principal may call (exec, delegate, transfer): the
// grant the owner made at approval. Empty for the owner, who may call
// everything the node offers, and for a principal without a pairing.
type Principal struct {
	Subject    string   `json:"subject"`
	Kind       string   `json:"kind"`
	Source     string   `json:"source"`
	Owner      bool     `json:"owner"`
	OnBehalfOf *Subject `json:"onBehalfOf,omitempty"`
	Surfaces   []string `json:"surfaces,omitempty"`
}
