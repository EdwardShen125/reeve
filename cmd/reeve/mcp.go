package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/mcpx"
	"github.com/EdwardShen125/reeve/internal/wire"
)

func init() { extraCommands = append(extraCommands, newMCPCmd) }

// `reeve mcp` is the proxy; `mcp serve` is its verb.
func newMCPCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "The MCP proxy: the MCP face of this machine's daemon on stdio",
		Args:  cobra.NoArgs,
	}
	cmd.AddCommand(newMCPServeCmd())
	return cmd
}

// `reeve mcp serve` is the stdio proxy (PROTOCOL section 12): MCP on
// stdin and stdout, the daemon serving the data root over its control
// endpoint on the other side. It is what `reeve setup` registers with
// Claude Code and Codex, by this binary's absolute path.
func newMCPServeCmd() *cobra.Command {
	var home string
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Serve the MCP face on stdin and stdout for the daemon of the data root",
		Long: "Serve the MCP face (PROTOCOL section 12) on stdin and stdout, the way Claude Code and\n" +
			"Codex launch it: `claude mcp add reeve -- reeve mcp serve --home <home>`.\n" +
			"Every tool call goes to the daemon serving the data root over its control endpoint,\n" +
			"as the owner; a daemon that is not running is named in each answer. A target that is\n" +
			"another node goes there over TLS with the pairing credential stored for it. Logs go to\n" +
			"logs/mcp.log under the data root, and stdout carries MCP and nothing else.\n" +
			"The proxy exits when its stdin closes.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runMCPServe(cmd.Context(), home)
		},
	}
	cmd.Flags().StringVar(&home, "home", "", "data root whose daemon to serve (default $REEVE_HOME or ~/reeve)")
	return cmd
}

// proxyOwner is the principal the proxy's face resolves every call to:
// the local user, who is the owner on the control endpoint the backend
// dials. The daemon resolves the same principal on its side; the face
// only needs one to answer with.
var proxyOwner = wire.Principal{Subject: "local", Kind: "owner", Source: "control", Owner: true}

// runMCPServe serves until the MCP client closes stdin. A signal ends it
// the same way: the client going away is how a stdio proxy ends, not an
// error to print.
func runMCPServe(ctx context.Context, home string) error {
	c, root, err := clientFor("", home)
	if err != nil {
		return err
	}
	log, closeLog := mcpLogger(root)
	defer closeLog()
	b := mcpx.New(c, root, log)
	// The profile tools are listed only when the daemon's hello
	// advertises their RPCs; hello is asked once, here. The face is
	// Interactive: the human is at this stdio's other end, so an approval
	// is put to them in the client's own dialog.
	server := mcpface.New(b.Face(ctx), version, mcpface.Interactive)
	log.Info("mcp proxy started", "home", root, "target", c.Target(), "version", version)
	err = server.Run(mcpface.WithPrincipal(ctx, proxyOwner, true), &mcp.StdioTransport{})
	log.Info("mcp proxy stopped", "err", errString(err))
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return nil
	}
	return err
}

// mcpLogger is the proxy's logger: JSON lines appended to logs/mcp.log
// under the data root. stdout is the MCP stream and stderr belongs to the
// MCP client, so a log file that cannot be opened falls back to stderr
// rather than silencing the proxy or failing it.
func mcpLogger(home string) (*slog.Logger, func()) {
	f, err := openProxyLog(filepath.Join(home, "logs", "mcp.log"))
	if err != nil {
		return slog.New(slog.NewJSONHandler(os.Stderr, nil)), func() {}
	}
	return slog.New(slog.NewJSONHandler(f, nil)), func() { _ = f.Close() }
}

// openProxyLog opens the proxy's log for appending, 0600 under the
// owner's directory.
func openProxyLog(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// #nosec G304 -- the path is the user's own reeve data root: logs/mcp.log.
	return os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
