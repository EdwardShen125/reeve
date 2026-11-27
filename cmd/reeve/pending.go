package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

func init() {
	extraCommands = append(extraCommands, newPendingCmd)
}

// pendingView mirrors one entry of reeve.pending.list.
type pendingView struct {
	PairingID  string            `json:"pairingId"`
	NodeID     string            `json:"nodeId"`
	Surfaces   []string          `json:"surfaces"`
	ClientInfo map[string]string `json:"clientInfo"`
	FirstSeen  time.Time         `json:"firstSeen"`
	// State is pending, or approved while the token waits for the poll.
	State      string    `json:"state"`
	Owner      bool      `json:"owner"`
	ApprovedAt time.Time `json:"approvedAt"`
}

// pairingRecord mirrors the Pairing record approve and deny answer with.
type pairingRecord struct {
	PairingID string   `json:"pairingId"`
	NodeID    string   `json:"nodeId"`
	Surfaces  []string `json:"surfaces"`
	Owner     bool     `json:"owner"`
	State     string   `json:"state"`
}

// `reeve pending` is the owner's view of pairing requests on this machine.
func newPendingCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "pending",
		Short: "Pairing requests waiting for this machine's owner",
		Args:  cobra.NoArgs,
	}
	cmd.AddCommand(newPendingListCmd(), newPendingApproveCmd(), newPendingDenyCmd())
	return cmd
}

// `reeve pending list` prints the requests, pending and approved-undelivered.
func newPendingListCmd() *cobra.Command {
	var home string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List pairing requests waiting for a decision or a pickup",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, root, err := clientFor("", home)
			if err != nil {
				return err
			}
			var list []pendingView
			if err := c.Call(cmd.Context(), "reeve.pending.list", map[string]any{}, &list); err != nil {
				return explain(err, root)
			}
			w := cmd.OutOrStdout()
			if len(list) == 0 {
				fmt.Fprintln(w, "no pairing requests")
				return nil
			}
			for _, p := range list {
				name := p.ClientInfo["name"]
				if name == "" {
					name = "-"
				}
				fmt.Fprintf(w, "%s  %s  %-8s  %-20s  %s  surfaces: %s\n", p.PairingID, p.NodeID, p.State, name, p.FirstSeen.Format(time.RFC3339), strings.Join(p.Surfaces, ", "))
				if p.State == "pending" {
					fmt.Fprintf(w, "  approve: %s%s\n  deny:    reeve pending deny %s%s\n", approveCommand(p.PairingID, p.Surfaces, home), ownerHint(p), p.PairingID, homeFlag(home))
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", "", "data root whose daemon to ask (default $REEVE_HOME or ~/reeve)")
	return cmd
}

// `reeve pending approve <pairingId> --surface exec,transfer [--owner]`
// approves the request with the surfaces the node may call; --owner makes
// the node an owner of this machine.
func newPendingApproveCmd() *cobra.Command {
	var home string
	var surfaces []string
	var owner bool
	cmd := &cobra.Command{
		Use:   "approve <pairingId> --surface exec[,transfer] [--owner]",
		Short: "Approve a pairing request with the surfaces the node may call",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			surfs, err := parseSurfaces(surfaces)
			if err != nil {
				return err
			}
			c, root, err := clientFor("", home)
			if err != nil {
				return err
			}
			var rec pairingRecord
			if err := c.Call(cmd.Context(), "reeve.pending.approve", map[string]any{"pairingId": args[0], "surfaces": surfs, "owner": owner}, &rec); err != nil {
				return explain(err, root)
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "pairing %s  node %s  approved  surfaces: %s%s\n", rec.PairingID, rec.NodeID, strings.Join(rec.Surfaces, ","), ownerNote(rec.Owner))
			fmt.Fprintln(out, "the caller collects the token with its next poll; the token never crosses the wire in the clear")
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&home, "home", "", "data root whose daemon to ask (default $REEVE_HOME or ~/reeve)")
	f.StringSliceVar(&surfaces, "surface", nil, "surfaces the node may call (exec, delegate, transfer)")
	f.BoolVar(&owner, "owner", false, "make the node an owner of this machine")
	_ = cmd.MarkFlagRequired("surface")
	return cmd
}

// `reeve pending deny <pairingId>` refuses the request; the caller's poll
// answers denied:true.
func newPendingDenyCmd() *cobra.Command {
	var home string
	cmd := &cobra.Command{
		Use:   "deny <pairingId>",
		Short: "Deny a pairing request",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, root, err := clientFor("", home)
			if err != nil {
				return err
			}
			var rec pairingRecord
			if err := c.Call(cmd.Context(), "reeve.pending.deny", map[string]any{"pairingId": args[0]}, &rec); err != nil {
				return explain(err, root)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "pairing %s  node %s  denied\n", rec.PairingID, rec.NodeID)
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", "", "data root whose daemon to ask (default $REEVE_HOME or ~/reeve)")
	return cmd
}

func ownerHint(p pendingView) string {
	if p.Owner {
		return " --owner"
	}
	return ""
}

func ownerNote(owner bool) string {
	if owner {
		return "  owner"
	}
	return ""
}
