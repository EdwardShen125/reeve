package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// hello reaches the daemon over its control endpoint by default, where this
// user is the owner; a target argument (http(s)://host:port, unix:///path,
// pipe:<name>) goes wherever it points.
//
// Over https the daemon's certificate is self-signed with the node key, so
// there is no CA: --pinned-node ed19:... verifies the server by its node id,
// without it only that the leaf is self-signed. The card is read first (it
// carries the node id); with a credential stored for that node (identity/
// pairings.json) reeve.hello follows, pinned to it, and the answer is the
// paired view; without one the card is the answer, with the instruction to
// compare the node id with `reeve hello` on that machine before pairing.
func newHelloCmd() *cobra.Command {
	var home, pinned string
	cmd := &cobra.Command{
		Use:   "hello [target]",
		Short: "Call reeve.hello on a daemon (default: this machine's, over its control endpoint) and print the answer",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := arg(args)
			if strings.HasPrefix(target, "https://") {
				return helloTLS(cmd, target, home, pinned)
			}
			if pinned != "" {
				return errors.New("--pinned-node needs an https target")
			}
			c, root, err := clientFor(target, home)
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
	cmd.Flags().StringVar(&pinned, "pinned-node", "", "for an https target: the node id (ed19:...) its certificate must derive; without it only a self-signed certificate is required")
	return cmd
}

// helloTLS is hello to an https target: the card first, over a connection
// pinned to --pinned-node or checked for a self-signed leaf, then
// reeve.hello when a credential is stored for the node the card names.
func helloTLS(cmd *cobra.Command, target, home, pinned string) error {
	root := home
	var err error
	if root == "" {
		if root, err = configHome(); err != nil {
			return err
		}
	}
	creds := rpcclient.Credentials{InsecureFirstContact: true}
	if pinned != "" {
		creds = rpcclient.Credentials{NodeID: pinned}
	}
	c, err := rpcclient.New(target, creds)
	if err != nil {
		return err
	}
	var card wire.Card
	if err := c.Get(cmd.Context(), "/v1/card", &card); err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	pairings, err := identity.ReadPairings(root)
	if err != nil {
		return err
	}
	entry, paired := pairings[card.NodeID]
	if !paired || entry.Token == "" {
		if err := enc.Encode(&card); err != nil {
			return err
		}
		how := "over a self-signed certificate that is not verified yet"
		if pinned != "" {
			how = "and its certificate derives the pinned node id"
		}
		fmt.Fprintf(out, "note: not paired with %s (%s), presented %s; compare the node id with `reeve hello` on that machine, then: reeve pair request --to %s --pinned-node %s --surface exec\n", card.Name, card.NodeID, how, target, card.NodeID)
		return nil
	}
	sign, err := identity.EnsureNodeKey(root)
	if err != nil {
		return err
	}
	pairedClient, err := rpcclient.New(target, rpcclient.Credentials{Token: entry.Token, Key: sign, NodeID: card.NodeID})
	if err != nil {
		return err
	}
	params := wire.HelloParams{ProtocolVersion: wire.ProtocolVersion, ClientInfo: map[string]any{"name": "reeve", "version": version}}
	var result json.RawMessage
	if err := pairedClient.Call(cmd.Context(), "reeve.hello", params, &result); err != nil {
		return explain(err, "")
	}
	return enc.Encode(&result)
}

func arg(args []string) string {
	if len(args) == 1 {
		return args[0]
	}
	return ""
}
