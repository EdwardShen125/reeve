package main

import (
	"errors"
	"os"

	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/agents/claude"
)

func init() { extraCommands = append(extraCommands, newBridgeCmd) }

// `reeve bridge serve` is the bridge the Claude adapter names in the
// CLI's --mcp-config: MCP on stdin and stdout with the one tool the CLI
// calls for a permission prompt, each call forwarded to the adapter over
// the run's socket. The CLI launches it by this binary's path; nobody
// runs it by hand.
func newBridgeCmd() *cobra.Command {
	var socket, token string
	cmd := &cobra.Command{
		Use:   "bridge",
		Short: "The permission bridge an adapter's agent launches (not run by hand)",
		Args:  cobra.NoArgs,
	}
	serve := &cobra.Command{
		Use:   "serve",
		Short: "Answer the agent's permission prompts from the adapter over the run's socket",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if token == "" {
				token = os.Getenv(claude.TokenEnv)
			}
			if token == "" {
				return errors.New("bridge: --token or " + claude.TokenEnv + " is required")
			}
			return claude.ServeBridge(cmd.Context(), socket, token, os.Stdin, os.Stdout)
		},
	}
	serve.Flags().StringVar(&socket, "socket", "", "the adapter's socket for this run")
	serve.Flags().StringVar(&token, "token", "", "the run's token (default $"+claude.TokenEnv+")")
	cmd.AddCommand(serve)
	return cmd
}
