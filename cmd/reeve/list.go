package main

import (
	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/wire"
)

func newListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list [target]",
		Short: "List the machines a daemon sees: itself and its peers",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var cards []wire.Card
			if err := call(cmd.Context(), targetArg(args), "reeve.fleet", nil, &cards); err != nil {
				return err
			}
			printFleet(cmd.OutOrStdout(), cards)
			return nil
		},
	}
}
