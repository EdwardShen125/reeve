package mcpface

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// The profile tools (PROTOCOL section 8.6, M6): the orchestrator's half
// of profiles. A profile is a named set of runtime overrides the target
// keeps and compiles when it starts an agent; profile_set upserts one,
// agent_configure makes one the machine's default. As with delegate, each
// is registered only over a Backend with its half, so a face without the
// half does not list it at all.
//
// The list is not a tool: the orchestrator reads the profiles a node
// runs off its card (each agent entry carries profile, model and
// endpoint, PROTOCOL section 5), so there is no profile_list here and
// the daemon's reeve.profile.list serves the CLI only.

// ToolProfileSet is the profile_set tool's name. It is not in ToolNames:
// a face lists it only when its backend has the half.
const ToolProfileSet = "profile_set"

// ProfileSetBackend is the optional half of a Backend that upserts a
// profile on the target (reeve.profile.set): a policy mutation on that
// node, audited there. A nil card is never an answer; the face turns one
// into internal_error.
type ProfileSetBackend interface {
	ProfileSet(ctx context.Context, p wire.Principal, target, name string, spec json.RawMessage) (*wire.Card, error)
}

var profileSetTool = &mcp.Tool{
	Name:        ToolProfileSet,
	Description: "Upsert a profile on a node (PROTOCOL section 8.6): spec is an object with the sections codex and/or claude (a model, a custom endpoint, the names of secrets), kept by reeve on the node and compiled when an agent starts; the vendor's own files are never written. A profile names secrets (env_key, a *_FROM key) and never carries a value: a literal under a secret-looking key is refused before anything is sent, since tool arguments end up in transcripts; set the value with `reeve secret set` on the node. Returns the node's card as it is afterwards. A policy mutation: approval per policy.configure. Changing the machine's default is agent_configure.",
	Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPtr(true), IdempotentHint: false, OpenWorldHint: boolPtr(false)},
	InputSchema: schema(map[string]any{
		"target": stringProperty("node name or node id; empty is this node"),
		"name":   stringProperty("the profile's name, 1..40 chars of [A-Za-z0-9_.-]; an existing profile of that name is replaced"),
		"spec":   map[string]any{"type": "object", "description": "the sections: {codex?: {model?, provider?: {id, base_url, env_key?, wire_api?}, extra?}, claude?: {model?, env?}}; secrets by name only"},
	}, "target", "name", "spec"),
}

// ProfileSetRequest is the profile_set tool's input, spelled as the
// schema spells it.
type ProfileSetRequest struct {
	Target string          `json:"target"`
	Name   string          `json:"name"`
	Spec   json.RawMessage `json:"spec"`
}

// secretKeyRe is the daemon's rule for a key that would hold a secret:
// token, secret, password, api_key, apikey, or any *_key. It is a mirror
// of internal/config's (which the face does not import); the two are
// kept the same by their table tests.
var secretKeyRe = regexp.MustCompile(`(?i)(token|secret|password|api_key|apikey|_key$)`)

// secretNamePath is the one place a secret-looking key names a secret
// rather than holding one: codex.provider.env_key, whose value is the
// name of the secret holding the provider's credential. A *_FROM key
// (claude.env.ANTHROPIC_AUTH_TOKEN_FROM) is a name everywhere.
var secretNamePath = []string{"codex", "provider", "env_key"}

// CheckProfileSpec refuses a spec that carries a secret-looking key with
// a literal value, before the spec is sent anywhere: tool arguments and a
// file's text end up in orchestrator transcripts and terminal scrolls,
// and a value must never. A key matching the daemon's rule would hold a
// secret unless it ends in _FROM or is codex.provider.env_key (both name
// one). The error names the key's path and never the value. A spec that
// is not a JSON object is invalid_params too. The daemon checks the same
// rule again when it stores the profile.
func CheckProfileSpec(spec json.RawMessage) error {
	spec = json.RawMessage(strings.TrimSpace(string(spec)))
	if len(spec) == 0 || spec[0] != '{' {
		return wire.NewError(wire.CodeInvalidParams, "spec", "spec is an object with the sections codex and/or claude")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(spec, &obj); err != nil {
		return wire.NewError(wire.CodeInvalidParams, "spec", "spec is not JSON: "+jsonError(err))
	}
	if key, found := secretIn(obj, nil); found {
		return wire.Errf(wire.CodeInvalidParams, "secret_in_spec",
			"spec.%s names a secret: profiles name secrets (%s_FROM); set the value with `reeve secret set` on the target",
			strings.Join(key, "."), key[len(key)-1])
	}
	return nil
}

// secretIn walks the object, and through it every nested object and
// array, and answers the path of the first key (in key order, so the
// refusal is the same every time) that would hold a secret.
func secretIn(obj map[string]json.RawMessage, path []string) ([]string, bool) {
	for _, k := range slices.Sorted(maps.Keys(obj)) {
		p := append(slices.Clip(path), k)
		if isSecretKey(k) && !slices.Equal(p, secretNamePath) {
			return p, true
		}
		if nested, found := secretInValue(obj[k], p); found {
			return nested, true
		}
	}
	return nil, false
}

// secretInValue is secretIn for a value: a nested object, or an array
// of either, in which case the path is the container's.
func secretInValue(raw json.RawMessage, path []string) ([]string, bool) {
	raw = json.RawMessage(strings.TrimSpace(string(raw)))
	if len(raw) == 0 {
		return nil, false
	}
	switch raw[0] {
	case '{':
		var m map[string]json.RawMessage
		if json.Unmarshal(raw, &m) == nil {
			return secretIn(m, path)
		}
	case '[':
		var list []json.RawMessage
		if json.Unmarshal(raw, &list) == nil {
			for _, item := range list {
				if nested, found := secretInValue(item, path); found {
					return nested, true
				}
			}
		}
	}
	return nil, false
}

// isSecretKey is whether a key would hold a secret: it matches the
// daemon's rule and is not a *_FROM reference.
func isSecretKey(k string) bool {
	return secretKeyRe.MatchString(k) && !strings.HasSuffix(strings.ToUpper(k), "_FROM")
}

// jsonError is a JSON error without the text it was parsing:
// encoding/json quotes the offending literal, which here may be the
// value of a secret.
func jsonError(err error) string {
	var se *json.SyntaxError
	switch {
	case errors.As(err, &se):
		return "not well-formed at byte " + strconv.FormatInt(se.Offset, 10)
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "not well-formed: cut short"
	}
	return "not well-formed"
}

// profileSet is the profile_set tool: the arguments checked (a name, an
// object spec without a secret value), then the backend's profile half,
// and the card it answers as the result. The caller's principal must be
// resolved, as for every tool.
func (f *face) profileSet(ctx context.Context, _ *mcp.CallToolRequest, in ProfileSetRequest) (*mcp.CallToolResult, any, error) {
	p, err := caller(ctx)
	if err != nil {
		return failure(err)
	}
	if in.Name == "" {
		return failure(wire.NewError(wire.CodeInvalidParams, "name", "name is the profile's name"))
	}
	if err := CheckProfileSpec(in.Spec); err != nil {
		return failure(err)
	}
	pb, ok := f.backend.(ProfileSetBackend)
	if !ok {
		return failure(wire.NewError(wire.CodeMethodNotFound, "not_shipped", "this node's daemon does not serve "+ToolProfileSet))
	}
	card, err := pb.ProfileSet(ctx, p, in.Target, in.Name, in.Spec)
	if err != nil {
		return failure(err)
	}
	if card == nil {
		return failure(wire.NewError(wire.CodeInternalError, "internal_error", "the daemon returned no card"))
	}
	return object(*card)
}
