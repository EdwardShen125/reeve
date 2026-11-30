package mcpface

// Input schemas are JSON Schema 2020-12 objects with additionalProperties
// false (PROTOCOL section 12), authored as maps so the wire carries a
// literal false rather than the {"not":{}} the SDK's inference emits. The
// SDK validates arguments against the resolved schema before the handler
// runs, so an unknown key is refused by the face, not by the daemon.

func schema(properties map[string]any, required ...string) map[string]any {
	s := map[string]any{
		"type":                 "object",
		"properties":           properties,
		"additionalProperties": false,
	}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func stringProperty(description string) map[string]any {
	return map[string]any{"type": "string", "description": description}
}

func booleanProperty(description string) map[string]any {
	return map[string]any{"type": "boolean", "description": description}
}

func integerProperty(description string) map[string]any {
	return map[string]any{"type": "integer", "description": description}
}

// arrayProperty is a list of items of one primitive type.
func arrayProperty(description, items string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": items}, "description": description}
}

// filterSchema is the PROTOCOL section 5 Filter: allOf over all, anyOf over
// any, each condition a card path compared with one of the operators. The
// condition's value is any JSON, so it is left unconstrained. field is a
// free string because capability paths name an id; its description is the
// field list, so a new field (leases, PROTOCOL section 10) is documented
// there with the operators that read it.
func filterSchema() map[string]any {
	condition := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"field": stringProperty("a card path: os, arch, name, presence.state, link.kind, load.cpu1m, load.memUsed, capabilities.<id>.version, capabilities.<id>.status, toolchains.<name>, leases (the resources the node holds as the card states them: contains = holds this one, ne = free of it, exists = holds any lease)"),
			"op":    map[string]any{"type": "string", "enum": []any{"eq", "ne", "gt", "ge", "lt", "le", "in", "contains", "exists"}},
			"value": map[string]any{"description": "a string, a number, a boolean, or an array for in"},
		},
		"required":             []string{"field", "op"},
		"additionalProperties": false,
	}
	list := map[string]any{"type": "array", "items": condition}
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"all": list,
			"any": list,
		},
		"additionalProperties": false,
	}
}
