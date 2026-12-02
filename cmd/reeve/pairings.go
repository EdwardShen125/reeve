package main

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"
)

func init() {
	extraCommands = append(extraCommands, newPairingsCmd, newRevokeCmd)
}

// storedPairing mirrors a jobs.Pairing as reeve.pairings lists it.
type storedPairing struct {
	NodeID    string    `json:"nodeId"`
	Surfaces  []string  `json:"surfaces"`
	Owner     bool      `json:"owner"`
	CreatedAt time.Time `json:"createdAt"`
	LastSeen  time.Time `json:"lastSeen"`
}

// `reeve pairings` lists the nodes paired with this machine.
func newPairingsCmd() *cobra.Command {
	var home string
	cmd := &cobra.Command{
		Use:   "pairings",
		Short: "List the nodes allowed to call this machine (what pending approve granted); the credentials this machine holds for others are in identity/pairings.json",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, root, err := clientFor("", home)
			if err != nil {
				return err
			}
			var list []storedPairing
			if err := c.Call(cmd.Context(), "reeve.pairings", map[string]any{}, &list); err != nil {
				return explain(err, root)
			}
			w := cmd.OutOrStdout()
			if len(list) == 0 {
				fmt.Fprintln(w, "no pairings")
				return nil
			}
			for _, p := range list {
				owner := "node"
				if p.Owner {
					owner = "owner"
				}
				fmt.Fprintf(w, "%s  %-5s  %s  paired %s  seen %s\n", p.NodeID, owner, fmt.Sprintf("%v", p.Surfaces), p.CreatedAt.Format(time.RFC3339), p.LastSeen.Format(time.RFC3339))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", "", "data root whose daemon to ask (default $REEVE_HOME or ~/reeve)")
	return cmd
}

// `reeve revoke <nodeId>` deletes a pairing: its token and key stop
// working together from the next request on.
func newRevokeCmd() *cobra.Command {
	var home string
	cmd := &cobra.Command{
		Use:   "revoke <nodeId>",
		Short: "Revoke a node's pairing",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, root, err := clientFor("", home)
			if err != nil {
				return err
			}
			if err := c.Call(cmd.Context(), "reeve.revoke", map[string]any{"nodeId": args[0]}, nil); err != nil {
				return explain(err, root)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "pairing %s revoked\n", args[0])
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", "", "data root whose daemon to ask (default $REEVE_HOME or ~/reeve)")
	return cmd
}
