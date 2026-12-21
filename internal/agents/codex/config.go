package codex

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/EdwardShen125/reeve/internal/agents"
)

// openaiProvider is the provider codex talks to when its config names
// none: the vendor's own, behind the ChatGPT login or OPENAI_API_KEY.
const openaiProvider = "openai"

// providerConfig is what Detect reads of the user's config.toml: who the
// app-server would talk to, and where that provider reads its key. It is
// the two facts of the TOML the credential question turns on; codex
// validates the rest of the file when it starts.
type providerConfig struct {
	// provider is the top-level model_provider, openaiProvider when the
	// file names none.
	provider string
	// envKey is model_providers.<provider>.env_key, "" when the provider
	// needs none.
	envKey string
	// defined reports whether the named provider is the built-in openai
	// or one the file defines: a table or a dotted key under
	// model_providers. A fact about the file, not a verdict: codex builds
	// providers in (ollama, lmstudio) that no table names, and a provider
	// the file names and defines nowhere is one codex refuses — which its
	// own load of the file says (Detect), not this.
	defined bool
}

// Keys are the environment variables a delegate run may read a codex
// credential from: OPENAI_API_KEY, and the key the provider the user's
// config.toml names reads, so a held secret under either name is passed
// without a profile naming it.
func (a Adapter) Keys(env agents.Env) []string {
	keys := []string{"OPENAI_API_KEY"}
	if k := a.providerConfig(env).envKey; k != "" && k != "OPENAI_API_KEY" {
		keys = append(keys, k)
	}
	return keys
}

// providerConfig reads the user's config.toml where codex does: $CODEX_HOME,
// or ~/.codex. A file that is missing or unreadable names nothing, which
// is the vendor's own provider.
func (a Adapter) providerConfig(env agents.Env) providerConfig {
	path := filepath.Join(codexHome(env), "config.toml")
	// #nosec G304 -- the vendor's own config.toml under the home the environment names; two facts are read from it, a provider's id and a key's name.
	b, err := os.ReadFile(path)
	if err != nil {
		return providerConfig{provider: openaiProvider, defined: true}
	}
	return readProviderConfig(strings.NewReader(string(b)), openaiProvider)
}

// codexHome is where codex keeps config.toml and auth.json: $CODEX_HOME
// when the environment names it, else ~/.codex under the home the
// environment names, else the process's own.
func codexHome(env agents.Env) string {
	if home := env["CODEX_HOME"]; home != "" {
		return home
	}
	home := env["HOME"]
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	return filepath.Join(home, ".codex")
}

// readProviderConfig reads the two facts Detect needs from a config.toml
// and skips every line it cannot read: a multi-line string, an inline
// table, a key it does not know. Codex validates the file itself when it
// starts; what is read here only decides which credential a delegate run
// needs. A provider the file names and does not define is reported
// undefined, so Detect cannot call the agent ready over it.
func readProviderConfig(r io.Reader, builtin string) providerConfig {
	pc := providerConfig{provider: builtin, defined: true}
	tables := map[string]bool{}
	envKeys := map[string]string{}
	var table []string
	inMulti := ""
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 16<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if inMulti != "" {
			if strings.Contains(line, inMulti) {
				inMulti = ""
			}
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			table = nil
			if name := strings.TrimPrefix(strings.TrimPrefix(line, "[["), "["); strings.HasSuffix(name, "]") {
				table = parseKeyPath(strings.TrimSuffix(strings.TrimSuffix(name, "]]"), "]"))
			}
			if len(table) == 2 && table[0] == "model_providers" {
				tables[table[1]] = true
			}
			continue
		}
		key, value, ok := cutAssignment(line)
		if !ok {
			continue
		}
		if ml := multiLineOpen(value); ml != "" {
			inMulti = ml
		}
		path := append(append([]string{}, table...), parseKeyPath(key)...)
		switch {
		case equalPath(path, "model_provider"):
			// A value not read (a multi-line string) names nothing.
			if v, ok := readString(value); ok {
				pc.provider = v
			}
		case len(path) == 3 && path[0] == "model_providers":
			tables[path[1]] = true
			if path[2] == "env_key" {
				if v, ok := readString(value); ok {
					envKeys[path[1]] = v
				}
			}
		}
	}
	if pc.provider != builtin {
		pc.defined = tables[pc.provider] || envKeys[pc.provider] != ""
	}
	pc.envKey = envKeys[pc.provider]
	return pc
}

// multiLineOpen answers the delimiter a multi-line string value opens and
// does not close on its own line, "" when it is not one; the lines until
// the closing delimiter are not keys.
func multiLineOpen(value string) string {
	for _, d := range []string{`"""`, `'''`} {
		if strings.HasPrefix(value, d) && !strings.Contains(strings.TrimPrefix(value, d), d) {
			return d
		}
	}
	return ""
}

// parseKeyPath reads a TOML key: bare parts, quoted parts, dots between.
// A part it cannot read is kept as written.
func parseKeyPath(s string) []string {
	var parts []string
	for s != "" {
		part, rest := splitDot(s)
		part = strings.TrimSpace(part)
		if q, ok := unquoteKey(part); ok {
			part = q
		}
		parts = append(parts, part)
		s = rest
	}
	return parts
}

// splitDot splits at the first dot outside quotes; rest is "" when there
// is none.
func splitDot(s string) (part, rest string) {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0 && c == '\\' && quote == '"':
			i++
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		case quote == 0 && c == '.':
			return s[:i], s[i+1:]
		}
	}
	return s, ""
}

// cutAssignment splits a TOML line into its key and the text of its value
// at the first = outside quotes.
func cutAssignment(line string) (key, value string, ok bool) {
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0 && c == '\\' && quote == '"':
			i++
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		case quote == 0 && c == '=':
			return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:]), true
		}
	}
	return "", "", false
}

// readString reads a TOML string value: basic, with its escapes, or
// literal. A multi-line string or anything else is not read.
func readString(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, `"""`) || strings.HasPrefix(s, "'''") {
		return "", false
	}
	if len(s) >= 2 && s[0] == '\'' {
		if end := strings.IndexByte(s[1:], '\''); end >= 0 {
			return s[1 : 1+end], true
		}
		return "", false
	}
	if len(s) >= 2 && s[0] == '"' {
		var b strings.Builder
		for i := 1; i < len(s); i++ {
			c := s[i]
			if c == '"' {
				return b.String(), true
			}
			if c != '\\' || i+1 >= len(s) {
				b.WriteByte(c)
				continue
			}
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case 'u', 'U':
				n := 4
				if s[i] == 'U' {
					n = 8
				}
				if i+n < len(s) {
					// At most eight hex digits: no overflow, and a
					// code point above Unicode's range is not read.
					var r uint32
					valid := true
					for j := 1; j <= n; j++ {
						d, ok := hexDigit(s[i+j])
						if !ok {
							valid = false
							break
						}
						r = r*16 + d
					}
					if valid && r <= unicode.MaxRune && utf8.ValidRune(rune(r)) {
						b.WriteRune(rune(r))
						i += n
						continue
					}
				}
				return "", false
			default:
				b.WriteByte(s[i])
			}
		}
	}
	return "", false
}

func hexDigit(c byte) (uint32, bool) {
	switch {
	case c >= '0' && c <= '9':
		return uint32(c - '0'), true
	case c >= 'a' && c <= 'f':
		return uint32(c-'a') + 10, true
	case c >= 'A' && c <= 'F':
		return uint32(c-'A') + 10, true
	}
	return 0, false
}

// unquoteKey reads a quoted key part.
func unquoteKey(s string) (string, bool) {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return readString(s)
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return s[1 : len(s)-1], true
	}
	return s, false
}

func equalPath(path []string, key string) bool {
	return len(path) == 1 && path[0] == key
}
