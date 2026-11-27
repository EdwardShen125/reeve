package main

import (
	"encoding/json"

	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// hello reaches the daemon over its control endpoint by default, where this
// user is the owner; a target argument (http(s)://host:port, unix:///path,
// pipe:<name>) goes wherever it points.
func newHelloCmd() *cobra.Command {
	var home string
	cmd := &cobra.Command{
		Use:   "hello [target]",
		Short: "Call reeve.hello on a daemon (default: this machine's, over its control endpoint) and print the answer",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, root, err := clientFor(arg(args), home)
			if err != nil {
				return err
			}
			params := wire.HelloParams{ProtocolVersion: wire.ProtocolVersion, ClientInfo: map[string]any{"name": "reeve", "version": version}}
			var result json.RawMessage
			if err := c.Call(cmd.Context(), "reeve.hello", params, &result); err != nil {
				return explain(err, root)
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(&result)
		},
	}
	cmd.Flags().StringVar(&home, "home", "", "data root whose daemon to call (default $REEVE_HOME or ~/reeve)")
	return cmd
}

func arg(args []string) string {
	if len(args) == 1 {
		return args[0]
	}
	return ""
}
