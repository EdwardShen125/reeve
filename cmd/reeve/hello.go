package main

import (
	"encoding/json"

	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/wire"
)

func newHelloCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "hello [target]",
		Short: "Call reeve.hello on a target (default http://127.0.0.1:4747) and print the answer",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			params := wire.HelloParams{ProtocolVersion: wire.ProtocolVersion, ClientInfo: map[string]any{"name": "reeve", "version": version}}
			var result json.RawMessage
			if err := call(cmd.Context(), targetArg(args), "reeve.hello", params, &result); err != nil {
				return err
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(&result)
		},
	}
}
