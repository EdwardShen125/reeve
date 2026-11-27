package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/spf13/cobra"
)

func init() { extraCommands = append(extraCommands, newSetupCmd) }

// serverName is the name reeve is registered under with every CLI.
const serverName = "reeve"

// `reeve setup` registers reeve into the Claude Code and Codex it finds,
// through their own CLIs (PROTOCOL section 8.7): `claude mcp add` and
// `codex mcp add`, never by editing their files. Each registration names
// the absolute path of this reeve binary and the data root, so the proxy
// the CLI launches is this one. One line per CLI: registered, already
// registered, not found (with the vendor's install command) or failed.
func newSetupCmd() *cobra.Command {
	var home, scope string
	var dryRun bool
	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Register reeve into the Claude Code and Codex it finds, through their own CLIs",
		Long: "Register reeve into the Claude Code and Codex it finds, through their own CLIs\n" +
			"(PROTOCOL section 8.7): `claude mcp add` and `codex mcp add`, never by editing\n" +
			"their files. The registration names this binary's absolute path and the data root.\n" +
			"Codex has one scope, its own config file; --scope project applies to Claude Code only.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			root := home
			var err error
			if root == "" {
				if root, err = configHome(); err != nil {
					return err
				}
			}
			if root, err = filepath.Abs(root); err != nil {
				return err
			}
			exe, err := os.Executable()
			if err != nil {
				return err
			}
			return setup(cmd.Context(), cmd.OutOrStdout(), setupOptions{
				Home: root, Scope: scope, DryRun: dryRun, Reeve: exe,
				LookPath: exec.LookPath, Run: runCLI,
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&home, "home", "", "data root the proxy will serve (default $REEVE_HOME or ~/reeve)")
	f.BoolVar(&dryRun, "dry-run", false, "print the registration commands and run nothing")
	f.StringVar(&scope, "scope", "user", "where Claude Code keeps the registration: user or project")
	return cmd
}

// setupOptions is what a registration needs: the data root and the scope,
// the reeve binary by absolute path, and the two ways out to the vendor
// CLIs, which tests replace.
type setupOptions struct {
	Home     string
	Scope    string
	DryRun   bool
	Reeve    string
	LookPath func(string) (string, error)
	Run      func(ctx context.Context, path string, args ...string) ([]byte, error)
}

// vendorCLI is one CLI reeve registers through: whether its `mcp add`
// takes a scope, and the install line when it is missing. The commands
// were read off `claude mcp add --help` and `codex mcp add --help`:
//
//	claude mcp add [options] <name> <commandOrUrl> [args...]   -s, --scope <scope> (local, user, project)
//	codex mcp add [OPTIONS] <NAME> (--url <URL> | -- <COMMAND>...)
//
// and both answer `mcp get <name>` with a non-zero exit for a name they
// do not know.
type vendorCLI struct {
	name   string
	scoped bool
	hint   string
}

var vendorCLIs = []vendorCLI{
	{name: "claude", scoped: true, hint: claudeInstallHint()},
	{name: "codex", hint: codexInstallHint()},
}

// claudeInstallHint is the vendor's official install command for this
// platform (PROTOCOL section 8.7).
func claudeInstallHint() string {
	if runtime.GOOS == "windows" {
		return "install Claude Code: https://claude.ai/install.ps1, or winget install Anthropic.ClaudeCode"
	}
	return "install Claude Code: https://claude.ai/install.sh, or brew install --cask claude-code"
}

// codexInstallHint is the vendor's official install command for this
// platform (PROTOCOL section 8.7).
func codexInstallHint() string {
	if runtime.GOOS == "windows" {
		return "install Codex: https://chatgpt.com/codex/install.ps1, or winget install -e --id OpenAI.Codex"
	}
	return "install Codex: https://chatgpt.com/codex/install.sh, or brew install --cask codex"
}

// proxyArgs is what follows the vendor's `--`: this reeve, serving the
// data root.
func (o setupOptions) proxyArgs() []string {
	return []string{o.Reeve, "mcp", "serve", "--home", o.Home}
}

// addArgs is the whole `mcp add` command line after the CLI's name.
func (o setupOptions) addArgs(v vendorCLI) []string {
	args := []string{"mcp", "add"}
	if v.scoped {
		args = append(args, "--scope", o.Scope)
	}
	return append(append(args, serverName, "--"), o.proxyArgs()...)
}

// where is the level the registration lands at, for the report.
func (o setupOptions) where(v vendorCLI) string {
	if v.scoped {
		return o.Scope
	}
	return "user"
}

// setup registers into every CLI it finds and reports one line each. A
// CLI that fails does not stop the next one; the verb fails if any did.
func setup(ctx context.Context, out io.Writer, o setupOptions) error {
	if o.Scope != "user" && o.Scope != "project" {
		return fmt.Errorf("--scope is user or project, not %q", o.Scope)
	}
	var failed []string
	for _, v := range vendorCLIs {
		if o.DryRun {
			fmt.Fprintf(out, "%s: dry-run: %s\n", v.name, commandLine(v.name, o.addArgs(v)))
			continue
		}
		path, err := o.LookPath(v.name)
		if err != nil {
			fmt.Fprintf(out, "%s: not found: %s\n", v.name, v.hint)
			continue
		}
		if !v.scoped && o.Scope == "project" {
			fmt.Fprintf(out, "%s: skipped: %s has one scope, its own config file; run setup with --scope user to register there\n", v.name, v.name)
			continue
		}
		// The CLI's own answer comes first: a reeve it already knows is
		// left as it is, whatever it points at.
		if _, err := o.Run(ctx, path, "mcp", "get", serverName); err == nil {
			fmt.Fprintf(out, "%s: already registered (%s)\n", v.name, o.where(v))
			continue
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if _, err := o.Run(ctx, path, o.addArgs(v)...); err != nil {
			fmt.Fprintf(out, "%s: failed: %v\n", v.name, err)
			failed = append(failed, v.name)
			continue
		}
		fmt.Fprintf(out, "%s: registered (%s): %s\n", v.name, o.where(v), commandLine(v.name, o.addArgs(v)))
	}
	if len(failed) > 0 {
		return fmt.Errorf("registration failed for %s", strings.Join(failed, ", "))
	}
	return nil
}

// commandLine is a command for the report: the words joined, each one
// that holds a space quoted.
func commandLine(name string, args []string) string {
	words := []string{name}
	for _, a := range args {
		if strings.ContainsAny(a, " \t'\"") {
			a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		words = append(words, a)
	}
	return strings.Join(words, " ")
}

// runCLI runs one vendor CLI found on the PATH and returns its output; a
// non-zero exit is an error that carries the CLI's own words.
func runCLI(ctx context.Context, path string, args ...string) ([]byte, error) {
	// #nosec G204 -- the program is the vendor CLI found on the PATH; the arguments are reeve's own.
	out, err := exec.CommandContext(ctx, path, args...).CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return out, nil
}
