package mcpface

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// Evaluate runs a Filter over a list of cards (PROTOCOL section 5) and
// orders the matches by load, lowest first (AC22); the reason says what
// placed each one. The daemon hands in this node and its fleet in the
// caller's tier, the proxy the fleet as the daemon answered it over RPC.
// limit caps the list; 0 is no cap. An unknown operator is invalid_params.
func Evaluate(cards []wire.Card, f wire.Filter, limit int) ([]Placement, error) {
	var out []Placement
	for _, c := range cards {
		ok, err := Match(f, c)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, Placement{Card: c, Reason: placementReason(c)})
		}
	}
	slices.SortStableFunc(out, func(x, y Placement) int { return compareLoad(x.Card, y.Card) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// Match evaluates a Filter against one card. An empty filter matches
// nothing; {"all":[]} with no any matches every card. Every condition in
// all must hold, and with an any list at least one of those too. An
// unknown operator is invalid_params.
func Match(f wire.Filter, c wire.Card) (bool, error) {
	if f.All == nil && f.Any == nil {
		return false, nil
	}
	for _, cond := range slices.Concat(f.All, f.Any) {
		if !slices.Contains(filterOps, cond.Op) {
			return false, wire.Errf(wire.CodeInvalidParams, "invalid_params", "filter operator %q is not one of %s", cond.Op, strings.Join(filterOps, ", "))
		}
	}
	for _, cond := range f.All {
		ok, err := evalCondition(cond, c)
		if err != nil || !ok {
			return false, err
		}
	}
	if len(f.Any) > 0 {
		anyOK := false
		for _, cond := range f.Any {
			ok, err := evalCondition(cond, c)
			if err != nil {
				return false, err
			}
			anyOK = anyOK || ok
		}
		if !anyOK {
			return false, nil
		}
	}
	return true, nil
}

// filterOps are the operators of PROTOCOL section 5.
var filterOps = []string{"eq", "ne", "gt", "ge", "lt", "le", "in", "contains", "exists"}

// evalCondition compares one card field with the condition's value.
func evalCondition(cond wire.Condition, c wire.Card) (bool, error) {
	v, present := cardField(c, cond.Field)
	var want any
	if len(cond.Value) > 0 {
		if err := json.Unmarshal(cond.Value, &want); err != nil {
			return false, wire.Errf(wire.CodeInvalidParams, "invalid_params", "filter value for %q is not JSON", cond.Field)
		}
	}
	switch cond.Op {
	case "exists":
		return present, nil
	case "contains":
		if !present {
			return false, nil
		}
		if items, ok := v.([]any); ok {
			return slices.ContainsFunc(items, func(item any) bool { return equalValues(item, want) }), nil
		}
		s, isString := v.(string)
		ws, _ := want.(string)
		return isString && strings.Contains(s, ws), nil
	case "ne":
		if cond.Field == "leases" {
			// Free of the resource: the value is not one of the names
			// the card holds. A plain ne over a list would be always
			// true (a list never equals a string), which is the one
			// answer a placement must not get wrong.
			items, _ := v.([]any)
			return !slices.ContainsFunc(items, func(item any) bool { return equalValues(item, want) }), nil
		}
		return !present || !equalValues(v, want), nil
	case "in":
		items, ok := want.([]any)
		if !ok {
			return false, wire.Errf(wire.CodeInvalidParams, "invalid_params", "filter value for %q: in takes an array", cond.Field)
		}
		for _, item := range items {
			if present && equalValues(v, item) {
				return true, nil
			}
		}
		return false, nil
	case "eq":
		return present && equalValues(v, want), nil
	}
	// Order comparisons: semver when both sides parse as semver, numbers
	// when both are numbers, strings otherwise; anything else does not match.
	if !present {
		return false, nil
	}
	n, ok := compareValues(v, want)
	if !ok {
		return false, nil
	}
	switch cond.Op {
	case "gt":
		return n > 0, nil
	case "ge":
		return n >= 0, nil
	case "lt":
		return n < 0, nil
	case "le":
		return n <= 0, nil
	}
	return false, nil
}

// cardField resolves a filter field, a card path, to the card's value. An
// absent value (load.memUsed not measured, a capability the card lacks) is
// present=false. On a stale card presence, link and agent auth are unknown
// and therefore absent (PROTOCOL section 5).
func cardField(c wire.Card, field string) (any, bool) {
	if c.Stale && (strings.HasPrefix(field, "presence.") || strings.HasPrefix(field, "link.")) {
		return nil, false
	}
	switch field {
	case "name":
		return c.Name, true
	case "nodeId":
		return c.NodeID, true
	case "os":
		return c.OS, true
	case "arch":
		return c.Arch, true
	case "shell":
		return c.Shell, true
	case "memGiB":
		return float64(c.MemGiB), true
	case "cpu.model":
		return c.CPU.Model, c.CPU.Model != ""
	case "cpu.cores":
		return float64(c.CPU.Cores), true
	case "presence.state":
		return c.Presence.State, c.Presence.State != ""
	case "presence.idleSec":
		return float64(c.Presence.IdleSec), true
	case "link.kind":
		return c.Link.Kind, c.Link.Kind != ""
	case "link.rttMs":
		if c.Link.RTTms == nil {
			return nil, false
		}
		return float64(*c.Link.RTTms), true
	case "load.cpu1m":
		return c.Load.CPU1m, true
	case "load.memUsed":
		if c.Load.MemUsed == nil {
			return nil, false
		}
		return *c.Load.MemUsed, true
	case "policy.exec":
		return c.Policy.Exec, true
	case "policy.transferMaxBytes":
		return float64(c.Policy.TransferMaxBytes), true
	case "stale":
		return c.Stale, true
	case "trimmed":
		return c.Trimmed, true
	case "agents":
		names := make([]any, 0, len(c.Agents))
		for _, a := range c.Agents {
			names = append(names, a.Name)
		}
		return names, true
	case "policy.delegate":
		delegates := make([]any, 0, len(c.Policy.Delegate))
		for _, d := range c.Policy.Delegate {
			delegates = append(delegates, d)
		}
		return delegates, true
	case "leases":
		// The resource names the card holds (PROTOCOL section 10), as
		// the card states them; present when there is any, so exists
		// means "holds a lease". ne is "free of" (evalCondition).
		names := make([]any, 0, len(c.Leases))
		for _, l := range c.Leases {
			names = append(names, l.Resource)
		}
		return names, len(names) > 0
	}
	if rest, ok := strings.CutPrefix(field, "toolchains."); ok {
		v, ok := c.Toolchains[rest]
		return v, ok
	}
	// capabilities.<id>.version | .status | .auth address one capability;
	// capabilities alone is the id list, and capabilities.<id> the id.
	if field == "capabilities" {
		ids := make([]any, 0, len(c.Capabilities))
		for _, cap := range c.Capabilities {
			ids = append(ids, cap.ID)
		}
		return ids, true
	}
	rest, isCap := strings.CutPrefix(field, "capabilities.")
	if !isCap {
		return nil, false
	}
	id, attr := rest, ""
	for _, suffix := range []string{"version", "status", "auth"} {
		if before, found := strings.CutSuffix(rest, "."+suffix); found {
			id, attr = before, suffix
			break
		}
	}
	for _, cap := range c.Capabilities {
		if cap.ID != id {
			continue
		}
		switch attr {
		case "version":
			return cap.Version, cap.Version != ""
		case "status":
			return cap.Status, cap.Status != ""
		case "auth":
			if c.Stale {
				return nil, false
			}
			return cap.Auth, cap.Auth != ""
		default:
			return cap.ID, true
		}
	}
	return nil, false
}

// equalValues compares two JSON values: numbers numerically, the rest by
// type and value.
func equalValues(a, b any) bool {
	af, aNum := toFloat(a)
	bf, bNum := toFloat(b)
	if aNum && bNum {
		return af == bf
	}
	return a == b
}

// compareValues orders two JSON values: as semver when both are strings
// that parse as such, numerically when both are numbers, bytewise for any
// other two strings. ok is false for a pair that has no order.
func compareValues(a, b any) (int, bool) {
	as, aStr := a.(string)
	bs, bStr := b.(string)
	if aStr && bStr {
		if n, ok := semverCompare(as, bs); ok {
			return n, true
		}
		return strings.Compare(as, bs), true
	}
	af, aNum := toFloat(a)
	bf, bNum := toFloat(b)
	if aNum && bNum {
		return cmp.Compare(af, bf), true
	}
	return 0, false
}

// toFloat is a JSON value as a number: json.Number from a decoded filter,
// the float64s and ints a card carries.
func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint64:
		return float64(n), true
	}
	return 0, false
}

// semverCompare orders two dot-separated numeric versions, 9.0 before
// 9.0.3; ok is false when either side is not one. A pre-release or build
// suffix is not a semver here: the card carries the vendor's plain version.
func semverCompare(a, b string) (int, bool) {
	parts := func(s string) ([3]int, bool) {
		var out [3]int
		text := strings.Split(s, ".")
		if len(text) > len(out) {
			return out, false
		}
		nums := make([]int, 0, len(out))
		for _, p := range text {
			n, err := strconv.Atoi(p)
			if err != nil || n < 0 || p == "" {
				return out, false
			}
			nums = append(nums, n)
		}
		copy(out[:], nums)
		return out, true
	}
	pa, ok := parts(a)
	if !ok {
		return 0, false
	}
	pb, ok := parts(b)
	if !ok {
		return 0, false
	}
	for i := range pa {
		if c := cmp.Compare(pa[i], pb[i]); c != 0 {
			return c, true
		}
	}
	return 0, true
}

// compareLoad orders cards for placement: lower cpu1m first, then lower
// memory use (an unmeasured one after every measured one), then by name so
// the order never depends on the list's.
func compareLoad(a, b wire.Card) int {
	if c := cmp.Compare(a.Load.CPU1m, b.Load.CPU1m); c != 0 {
		return c
	}
	switch {
	case a.Load.MemUsed == nil && b.Load.MemUsed != nil:
		return 1
	case a.Load.MemUsed != nil && b.Load.MemUsed == nil:
		return -1
	case a.Load.MemUsed != nil && b.Load.MemUsed != nil:
		if c := cmp.Compare(*a.Load.MemUsed, *b.Load.MemUsed); c != 0 {
			return c
		}
	}
	return strings.Compare(a.Name, b.Name)
}

// placementReason says what placed the card: its load, and its presence
// and link when the card is fresh; on a stale card those are unknown, and
// the reason says so (PROTOCOL section 5).
func placementReason(c wire.Card) string {
	var b strings.Builder
	fmt.Fprintf(&b, "cpu1m %.2f", c.Load.CPU1m)
	if c.Load.MemUsed != nil {
		fmt.Fprintf(&b, ", mem %.0f%% used", *c.Load.MemUsed*100)
	} else {
		b.WriteString(", mem unknown")
	}
	if c.Stale {
		b.WriteString("; stale card: presence, auth and link unknown")
		return b.String()
	}
	fmt.Fprintf(&b, "; presence %s", c.Presence.State)
	if c.Link.Kind != "" {
		fmt.Fprintf(&b, ", %s link", c.Link.Kind)
	}
	return b.String()
}
