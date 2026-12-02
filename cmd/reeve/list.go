package main

import (
	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// list asks a daemon for its fleet: itself and the peers it has cached. The
// daemon is this machine's, over its control endpoint, unless a target is
// given.
func newListCmd() *cobra.Command {
	var home string
	cmd := &cobra.Command{
		Use:   "list [target]",
		Short: "List the machines a daemon sees: itself, its configured peers and the nodes mDNS found",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, root, err := clientFor(arg(args), home)
			if err != nil {
				return err
			}
			var cards []wire.Card
			if err := c.Call(cmd.Context(), "reeve.fleet", nil, &cards); err != nil {
				return explain(err, root)
			}
			printFleet(cmd.OutOrStdout(), cards)
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", "", "data root whose daemon to ask (default $REEVE_HOME or ~/reeve)")
	return cmd
}
