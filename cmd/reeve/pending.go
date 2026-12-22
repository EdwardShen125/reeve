package main

import (
	"errors"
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
			waiting := 0
			for _, p := range list {
				if p.State == "pending" {
					waiting++
				}
			}
			for _, p := range list {
				name := p.ClientInfo["name"]
				if name == "" {
					name = "-"
				}
				fmt.Fprintf(w, "%s  %s  %-8s  %-20s  %s  surfaces: %s\n", p.PairingID, p.NodeID, p.State, name, p.FirstSeen.Format(time.RFC3339), strings.Join(p.Surfaces, ", "))
				if p.State == "pending" {
					// One request waiting: the id is not needed.
					id := p.PairingID
					if waiting == 1 {
						id = ""
					}
					fmt.Fprintf(w, "  approve: %s\n  deny:    reeve pending deny %s%s\n", approveCommand(id, p.Owner, home), p.PairingID, homeFlag(home))
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", "", "data root whose daemon to ask (default $REEVE_HOME or ~/reeve)")
	return cmd
}

// `reeve pending approve [<pairingId>] [--surface exec,transfer] [--owner|--no-owner]`
// approves the request with the surfaces the node may call. No id names
// the one request that waits; no --surface grants what was asked for;
// neither --owner nor --no-owner makes the first pairing a fresh machine
// gets its owner's and one after that not, unless said.
func newPendingApproveCmd() *cobra.Command {
	var home string
	var surfaces []string
	var owner, noOwner bool
	cmd := &cobra.Command{
		Use:   "approve [<pairingId>] [--surface exec[,transfer]] [--owner|--no-owner]",
		Short: "Approve a pairing request with the surfaces the node may call",
		Args:  cobra.RangeArgs(0, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if owner && noOwner {
				return errors.New("--owner and --no-owner name opposite decisions")
			}
			surfs, err := parseSurfaces(surfaces)
			if err != nil {
				return err
			}
			c, root, err := clientFor("", home)
			if err != nil {
				return err
			}
			id := ""
			if len(args) == 1 {
				id = args[0]
			} else {
				var list []pendingView
				if err := c.Call(cmd.Context(), "reeve.pending.list", map[string]any{}, &list); err != nil {
					return explain(err, root)
				}
				var waiting []pendingView
				for _, p := range list {
					if p.State == "pending" {
						waiting = append(waiting, p)
					}
				}
				switch len(waiting) {
				case 0:
					return errors.New("no pairing requests are waiting")
				case 1:
					id = waiting[0].PairingID
				default:
					var lines strings.Builder
					for _, p := range waiting {
						fmt.Fprintf(&lines, "  %s  %s  %s\n", p.PairingID, p.ClientInfo["name"], strings.Join(p.Surfaces, ","))
					}
					return fmt.Errorf("%d pairing requests are waiting; name the id:\n%s", len(waiting), lines.String())
				}
			}
			params := map[string]any{"pairingId": id}
			if len(surfs) > 0 {
				params["surfaces"] = surfs
			}
			if owner {
				params["owner"] = true
			} else if noOwner {
				params["owner"] = false
			}
			var rec pairingRecord
			if err := c.Call(cmd.Context(), "reeve.pending.approve", params, &rec); err != nil {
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
	f.StringSliceVar(&surfaces, "surface", nil, "surfaces the node may call (exec, delegate, transfer); default what the request asked for")
	f.BoolVar(&owner, "owner", false, "make the node an owner of this machine")
	f.BoolVar(&noOwner, "no-owner", false, "do not make the node an owner, even where the default would")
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

func ownerNote(owner bool) string {
	if owner {
		return "  owner"
	}
	return ""
}
