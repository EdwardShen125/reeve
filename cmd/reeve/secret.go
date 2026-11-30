package main

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/fleet"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/secrets"
	"github.com/EdwardShen125/reeve/internal/wire"
)

func init() {
	extraCommands = append(extraCommands, newSecretCmd)
}

// The flags the three verbs share.
const (
	dataRootFlag   = "data root whose daemon to ask, and whose pairings --target is looked up in (default $REEVE_HOME or ~/reeve)"
	nodeTargetFlag = "node name or node id to act on (default: this machine); the node must have approved this machine as an owner (--owner, or its owner.nodes)"
)

// `reeve secret` manages the secrets a profile names (PROTOCOL section
// 8.6): on this machine, over the local daemon's control endpoint where
// this user is the owner, or with --target on a node this machine paired
// with and that approved it as an owner (--owner, owner.nodes). A value is
// read from stdin and travels in the X-Reeve-Secret header alone: never in
// a request body, never printed.
func newSecretCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "secret",
		Short: "Set, remove and list the secrets a machine's profiles name",
		Args:  cobra.NoArgs,
	}
	cmd.AddCommand(newSecretSetCmd(), newSecretRmCmd(), newSecretLsCmd())
	return cmd
}

// `reeve secret set NAME` reads the value from stdin (all of it, with the
// one trailing newline a pipe adds trimmed) and stores it under NAME.
func newSecretSetCmd() *cobra.Command {
	var home, target string
	cmd := &cobra.Command{
		Use:   "set <name>",
		Short: "Store a secret's value, read from stdin, on this machine or on a paired node",
		Long: "Store a secret's value, read from stdin, on this machine, or with --target on a node this machine paired with as an owner.\n" +
			"The name is what a profile's env_key or *_FROM entry refers to (1..120 chars of [A-Za-z0-9_.-]).\n" +
			"Example: printf %s \"$KEY\" | reeve secret set LLAM_KEY\n" +
			"The value travels to the daemon in the X-Reeve-Secret header alone (over TLS to a paired node),\n" +
			"is never echoed, and never appears in logs, cards or the audit chain.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !secrets.ValidName(args[0]) {
				return fmt.Errorf("secret name %q: 1..120 chars of [A-Za-z0-9_.-]", args[0])
			}
			raw, err := io.ReadAll(cmd.InOrStdin())
			if err != nil {
				return fmt.Errorf("reading the value from stdin: %w", err)
			}
			value := trimTrailingNewline(string(raw))
			if value == "" {
				return errors.New("the value read from stdin is empty; pipe it in: printf %s \"$KEY\" | reeve secret set NAME")
			}
			c, root, err := secretClient(target, home)
			if err != nil {
				return err
			}
			res, err := c.SecretSet(cmd.Context(), args[0], value)
			if err != nil {
				return explainSecret(err, root, target)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "secret %s set%s\n", fleet.Sanitize(res.Name), onTarget(target))
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", "", dataRootFlag)
	cmd.Flags().StringVar(&target, "target", "", nodeTargetFlag)
	return cmd
}

// `reeve secret rm NAME` removes a secret.
func newSecretRmCmd() *cobra.Command {
	var home, target string
	cmd := &cobra.Command{
		Use:   "rm <name>",
		Short: "Remove a secret from this machine or from a paired node",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, root, err := secretClient(target, home)
			if err != nil {
				return err
			}
			name, err := c.SecretDelete(cmd.Context(), args[0])
			if err != nil {
				return explainSecret(err, root, target)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "secret %s removed%s\n", fleet.Sanitize(name), onTarget(target))
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", "", dataRootFlag)
	cmd.Flags().StringVar(&target, "target", "", nodeTargetFlag)
	return cmd
}

// `reeve secret ls` prints the names, one per line.
func newSecretLsCmd() *cobra.Command {
	var home, target string
	cmd := &cobra.Command{
		Use:   "ls",
		Short: "List the secrets set on this machine or on a paired node, by name",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, root, err := secretClient(target, home)
			if err != nil {
				return err
			}
			names, err := c.SecretList(cmd.Context())
			if err != nil {
				return explainSecret(err, root, target)
			}
			w := cmd.OutOrStdout()
			for _, n := range names {
				fmt.Fprintln(w, fleet.Sanitize(n))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", "", dataRootFlag)
	cmd.Flags().StringVar(&target, "target", "", nodeTargetFlag)
	return cmd
}

// secretClient is the client a secret verb uses: without --target, this
// machine's daemon over the control endpoint, where this user is the owner
// (the data root comes back for explain); with --target, the paired node
// (pairedClient), which explains for itself.
func secretClient(target, home string) (*rpcclient.Client, string, error) {
	if target == "" {
		return clientFor("", home)
	}
	c, err := pairedClient(target, home)
	return c, "", err
}

// pairedClient is the client for --target: a node this machine paired with
// (PROTOCOL section 8.8), found in identity/pairings.json under its node id
// or the name stored with the pairing, dialed at its URL with the stored
// token and this machine's node key. Over https the server is pinned to its
// node id, as every paired call is; over http (a loopback or trusted
// listener, the network rule) nothing pins it, and the header travels as
// the bearer does. The node answers the secret methods to an owner only:
// this machine must have been approved with --owner, or be in its
// owner.nodes.
func pairedClient(target, home string) (*rpcclient.Client, error) {
	root, err := dataRoot(home)
	if err != nil {
		return nil, err
	}
	pairings, err := identity.ReadPairings(root)
	if err != nil {
		return nil, err
	}
	id, entry, ok := lookupPairing(pairings, target)
	if !ok {
		return nil, fmt.Errorf("not paired with %q: pair first (`reeve pair request --to <url>`), or leave out --target for this machine", target)
	}
	sign, err := identity.EnsureNodeKey(root)
	if err != nil {
		return nil, err
	}
	creds := rpcclient.Credentials{Token: entry.Token, Key: sign}
	if strings.HasPrefix(entry.URL, "https://") {
		creds.NodeID = id
	}
	return rpcclient.New(entry.URL, creds)
}

// lookupPairing finds target among the pairings by node id first, then by
// the name stored with the pairing (the lowest node id wins a tie).
func lookupPairing(pairings identity.PairingsFile, target string) (string, identity.Pairing, bool) {
	if p, ok := pairings[target]; ok {
		return target, p, true
	}
	for _, id := range slices.Sorted(maps.Keys(pairings)) {
		if p := pairings[id]; p.Name == target {
			return id, p, true
		}
	}
	return "", identity.Pairing{}, false
}

// explainSecret is explain for the secret verbs. Without a target it is
// explain; with one, a node that cannot be reached and a node that answers
// method_not_found each say what that means for a secret, beside the
// daemon's own text. The error never carries the value.
func explainSecret(err error, root, target string) error {
	if target == "" {
		return explain(err, root)
	}
	var d *rpcclient.DialError
	if errors.As(err, &d) {
		return fmt.Errorf("%s cannot be reached: %w", target, err)
	}
	var we *wire.Error
	if errors.As(err, &we) && we.Code == wire.CodeMethodNotFound {
		return fmt.Errorf("%s does not answer the secret methods to this machine: it keeps no secret store, or this machine is not an owner there (approve the pairing with --owner, or list this node in its owner.nodes): %w", target, err)
	}
	return fmt.Errorf("%s: %w", target, err)
}

// onTarget is the " on <node>" a confirmation carries for a --target.
func onTarget(target string) string {
	if target == "" {
		return ""
	}
	return " on " + target
}

// trimTrailingNewline removes the one line ending a pipe or a terminal adds
// to the value (`echo`, a heredoc, a paste into a prompt that submits on
// Enter); a newline inside the value stays, and so does a blank final line.
func trimTrailingNewline(s string) string {
	if strings.HasSuffix(s, "\n") {
		s = strings.TrimSuffix(strings.TrimSuffix(s, "\n"), "\r")
	}
	return s
}
