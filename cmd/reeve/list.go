package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// list asks a daemon for its fleet: itself and the peers it has cached. The
// daemon is this machine's, over its control endpoint, unless a target is
// given. The PAIRED column is read from this machine's data root: which
// card is its own and which nodes it holds a pairing for.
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
			printFleetWith(cmd.OutOrStdout(), cards, homePairedColumn(listHome(home, root)))
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", "", "data root whose daemon to ask (default $REEVE_HOME or ~/reeve)")
	return cmd
}

// listHome is the data root the PAIRED column reads: the one the daemon was
// found under, else — a target was named, another machine's fleet — this
// machine's own, whose pairings are still what "paired" means here. One
// that cannot be resolved is "", which is no knowledge.
func listHome(home, root string) string {
	if root != "" {
		return root
	}
	r, err := dataRoot(home)
	if err != nil {
		return ""
	}
	return r
}

// homePairedColumn is the PAIRED column for the data root home: "self" for
// the node whose key is under identity, read only — list creates nothing,
// so a home with no key has no self — and "yes" for a node identity/
// pairings.json holds a credential for. A file that cannot be read knows
// nothing, which is "-": list is not the verb to fail on it. No home is no
// column at all.
func homePairedColumn(home string) pairedColumn {
	if home == "" {
		return nil
	}
	self := localNodeID(home)
	var paired identity.PairingsFile
	if m, err := identity.ReadPairings(home); err == nil {
		paired = m
	}
	return func(nodeID string) string {
		switch {
		case self != "" && nodeID == self:
			return "self"
		case nodeID != "":
			if _, ok := paired[nodeID]; ok {
				return "yes"
			}
		}
		return "-"
	}
}

// localNodeID is the node id of the key under home, or "" when there is
// none: the file is identity's (base64 RawURL of the ed25519 private key,
// as identity.parseKey reads it), read here rather than through
// identity.EnsureNodeKey, which would create one. A damaged key is "": the
// daemon refuses to start on it, and list reads past it.
func localNodeID(home string) string {
	// #nosec G304 -- the path is the user's own reeve data root / node key location.
	raw, err := os.ReadFile(filepath.Join(home, "identity", "node.key"))
	if err != nil {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(b) != ed25519.PrivateKeySize {
		return ""
	}
	return identity.NodeID(ed25519.PrivateKey(b).Public())
}
