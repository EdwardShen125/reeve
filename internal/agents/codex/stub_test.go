package codex

// The stub: this test binary re-executed as `codex` from a PATH that holds
// nothing else (the internal/exec TestHelperProcess technique, without
// test flags so the binary can sit on PATH). It replays a fixture: for
// each request the adapter sends it answers with the recorded lines, in
// order, and it records what it saw. Controlled by environment only:
//
//	REEVE_CODEX_STUB=1                 makes the binary the stub
//	REEVE_CODEX_STUB_FIXTURE=<path>    the dialogue to replay (empty: wait for EOF)
//	REEVE_CODEX_STUB_RECORD=<path>     where the record is written
//	REEVE_CODEX_STUB_VERSION=<text>    what --version prints
//	REEVE_CODEX_STUB_LOGIN=<code>      what login status exits with
//	REEVE_CODEX_STUB_CONFIG_ERROR=<t>  login status answers the config-load error <t> (0.179.0's words) and exits 1, as the real one does before the login question
//	REEVE_CODEX_ECHO=<text>            echoed into the record, to prove Session.Env arrived

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// stubRoot holds the stub binaries the tests put on PATH. It is made once
// and removed after the run: Windows refuses to unlink an executable whose
// process has only just ended, so a t.TempDir() cleanup would fail the
// test that used it.
var stubRoot string

func TestMain(m *testing.M) {
	if os.Getenv("REEVE_CODEX_STUB") == "1" {
		os.Exit(stubMain())
	}
	root, err := os.MkdirTemp("", "reeve-codex-stub-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "stub root:", err)
		os.Exit(1)
	}
	stubRoot = root
	code := m.Run()
	// The last stub's image may still be mapped for a moment: retry a
	// little, and leave the directory rather than fail the run over it.
	for range 40 {
		if os.RemoveAll(stubRoot) == nil {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	os.Exit(code)
}

// stubRecord is what the stub saw; the test reads it back.
type stubRecord struct {
	Argv      []string       `json:"argv"`
	Cwd       string         `json:"cwd"`
	PID       int            `json:"pid"`
	Echo      string         `json:"echo,omitempty"`
	Methods   []string       `json:"methods"`
	Decisions map[string]any `json:"decisions"`
	// Start and Resume are thread/start's and thread/resume's params as
	// sent, for the tests that read what the thread was asked for.
	Start  json.RawMessage `json:"start,omitempty"`
	Resume json.RawMessage `json:"resume,omitempty"`
	// Violations are wire rules the adapter broke.
	Violations []string `json:"violations,omitempty"`
}

// stubStep is one fixture line: after the adapter sends the method (or
// answers the request id) named by After, the stub writes Send in order,
// then stderr, garbage, closes stdout or hangs.
type stubStep struct {
	After   string            `json:"after"`
	Send    []json.RawMessage `json:"send,omitempty"`
	Stderr  string            `json:"stderr,omitempty"`
	Garbage string            `json:"garbage,omitempty"`
	Close   bool              `json:"close,omitempty"`
	Hang    bool              `json:"hang,omitempty"`
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func stubMain() int {
	args := os.Args[1:]
	rec := &stubRecord{Argv: args, PID: os.Getpid(), Echo: os.Getenv("REEVE_CODEX_ECHO"), Methods: []string{}, Decisions: map[string]any{}}
	rec.Cwd, _ = os.Getwd()
	path := os.Getenv("REEVE_CODEX_STUB_RECORD")
	save := func() {
		if path == "" {
			return
		}
		// Written whole, so a test reading it mid-run never sees half.
		b, _ := json.Marshal(rec)
		tmp := path + ".tmp"
		if os.WriteFile(tmp, b, 0o600) == nil {
			_ = os.Rename(tmp, path)
		}
	}
	save()
	switch {
	case len(args) == 1 && args[0] == "--version":
		fmt.Fprintln(os.Stdout, envOr("REEVE_CODEX_STUB_VERSION", "codex-cli 0.144.6"))
		return 0
	case len(args) == 2 && args[0] == "login" && args[1] == "status":
		if e := os.Getenv("REEVE_CODEX_STUB_CONFIG_ERROR"); e != "" {
			// What codex-cli 0.179.0 prints, with the file it read: the
			// refusal comes before the login question, and the app-server
			// (which loads the same file) only logs it and uses defaults.
			fmt.Fprintf(os.Stderr, "Error loading configuration: %s: %s\nHow to fix: set `wire_api = \"responses\"` in your provider config.\nMore info: https://github.com/openai/codex/discussions/7782\n", filepath.Join(os.Getenv("CODEX_HOME"), "config.toml"), e)
			return 1
		}
		if envOr("REEVE_CODEX_STUB_LOGIN", "0") == "0" {
			fmt.Fprintln(os.Stdout, "Logged in using ChatGPT")
			return 0
		}
		fmt.Fprintln(os.Stderr, "Not logged in. Run `codex login` to sign in.")
		return 1
	case len(args) >= 1 && args[0] == "app-server":
		return stubServer(args[1:], rec, save)
	}
	fmt.Fprintln(os.Stderr, "stub codex: unexpected argv", args)
	return 2
}

func stubServer(_ []string, rec *stubRecord, save func()) int {
	var steps []stubStep
	if f := os.Getenv("REEVE_CODEX_STUB_FIXTURE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			fmt.Fprintln(os.Stderr, "stub codex: fixture:", err)
			return 2
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			var s stubStep
			if err := json.Unmarshal([]byte(line), &s); err != nil {
				fmt.Fprintln(os.Stderr, "stub codex: fixture line:", err)
				return 2
			}
			steps = append(steps, s)
		}
	}
	out := bufio.NewWriter(os.Stdout)
	cwd, _ := os.Getwd()
	cwdJSON, _ := json.Marshal(filepath.ToSlash(cwd))
	cwdJSON = cwdJSON[1 : len(cwdJSON)-1]
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 0, 64<<10), 16<<20)
	for in.Scan() {
		line := bytes.TrimSpace(in.Bytes())
		if len(line) == 0 {
			continue
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(line, &m); err != nil {
			rec.Violations = append(rec.Violations, "not JSON: "+string(line))
			save()
			return 2
		}
		if _, ok := m["jsonrpc"]; ok {
			rec.Violations = append(rec.Violations, "jsonrpc field on the wire: "+string(line))
		}
		key := unquote(m["method"])
		if key == "" {
			// A response to a server request: what the adapter decided,
			// or the error it answered with.
			key = unquote(m["id"])
			if key != "" {
				if res := m["result"]; len(res) > 0 {
					rec.Decisions[key] = res
				} else {
					rec.Decisions[key] = m["error"]
				}
			}
		} else {
			rec.Methods = append(rec.Methods, key)
			if key == "thread/start" || key == "thread/resume" {
				if key == "thread/start" {
					rec.Start = m["params"]
				} else {
					rec.Resume = m["params"]
				}
			}
		}
		save()
		for i := range steps {
			if steps[i].After == "" || steps[i].After != key {
				continue
			}
			st := steps[i]
			steps[i].After = "" // consumed
			for _, raw := range st.Send {
				// "/worktree" in a fixture is the stub's cwd, the
				// adapter's Session.Worktree.
				line := bytes.ReplaceAll(raw, []byte(`/worktree`), cwdJSON)
				if _, err := out.Write(fillID(line, m["id"])); err != nil {
					return 2
				}
				if _, err := out.WriteString("\n"); err != nil {
					return 2
				}
			}
			_ = out.Flush()
			if st.Stderr != "" {
				_, _ = os.Stderr.WriteString(st.Stderr)
			}
			if st.Garbage != "" {
				_, _ = os.Stdout.WriteString(st.Garbage + "\n")
			}
			switch {
			case st.Close:
				_ = out.Flush()
				return 0
			case st.Hang:
				for {
					time.Sleep(time.Hour)
				}
			}
		}
	}
	return 0
}

// fillID copies the request's id into a recorded response that has none.
func fillID(raw, id json.RawMessage) []byte {
	if len(id) == 0 {
		return raw
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return raw
	}
	_, hasError := m["error"]
	_, hasID := m["id"]
	if (len(m["result"]) > 0 || hasError) && !hasID {
		m["id"] = id
		b, err := json.Marshal(m)
		if err == nil {
			return b
		}
	}
	return raw
}

// unquote is a JSON string's text, or the raw token.
func unquote(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	return string(raw)
}
