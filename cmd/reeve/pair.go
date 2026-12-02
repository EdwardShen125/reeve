package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/pairing"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// pairPollResult mirrors reeve.pair.poll's result once approved.
type pairPollResult struct {
	Token    string   `json:"token"`
	Surfaces []string `json:"surfaces"`
}

// pollInterval is how often `reeve pair request` asks for a decision.
const pollInterval = time.Second

func init() {
	extraCommands = append(extraCommands, newPairCmd)
}

// `reeve pair request` asks a target to pair with this machine: it signs
// the request with the local node key, prints the pairing id and the
// approve command to run on the target, then polls until the owner decides.
// On delivery it opens the seal with the local enc key and stores the
// credential under identity/pairings.json. Ctrl-C leaves the request
// pending on the target; `reeve pair poll` collects it later.
func newPairCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "pair",
		Short: "Pair this machine with another reeve node",
		Args:  cobra.NoArgs,
	}
	cmd.AddCommand(newPairRequestCmd(), newPairPollCmd())
	return cmd
}

// pairKeys is what a pair verb needs from the data root: the node key that
// signs and the enc key pair the token is sealed to.
type pairKeys struct {
	nodeID string
	sign   ed25519.PrivateKey
	enc    []byte
	encPub []byte
}

func loadPairKeys(root string) (pairKeys, error) {
	sign, err := identity.EnsureNodeKey(root)
	if err != nil {
		return pairKeys{}, err
	}
	enc, encPub, err := identity.EnsureEncKey(root)
	if err != nil {
		return pairKeys{}, err
	}
	return pairKeys{nodeID: identity.NodeID(sign.Public()), sign: sign, enc: enc, encPub: encPub}, nil
}

func newPairRequestCmd() *cobra.Command {
	var home, to, name, pinned string
	var surfaces []string
	var noWait bool
	cmd := &cobra.Command{
		Use:   "request --to <url|name|node-id> --surface exec[,transfer]",
		Short: "Ask a target to pair with this machine and wait for the owner's decision",
		Long: "Ask a target to pair with this machine: the request is signed with the local node key,\n" +
			"the owner approves it on the target with the command printed here, and the sealed\n" +
			"token is collected and stored under identity/pairings.json (0600; the OS keychain\n" +
			"replaces that file in M5). Ctrl-C leaves the request pending; `reeve pair poll`\n" +
			"collects the token later. --to may name a node the daemon found (`reeve list`): the\n" +
			"https target is then pinned to the node id its card carried, and a name two nodes\n" +
			"carry is refused, so name the node id.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if to == "" {
				return errors.New("give --to, the target's URL, name or node id")
			}
			surfs, err := parseSurfaces(surfaces)
			if err != nil {
				return err
			}
			root, err := dataRoot(home)
			if err != nil {
				return err
			}
			to, pinned, err = resolveTo(cmd, home, to, pinned)
			if err != nil {
				return err
			}
			keys, err := loadPairKeys(root)
			if err != nil {
				return err
			}
			// Signed with the node key, no token: there is no pairing yet.
			// Over https this is the first contact unless --pinned-node
			// names the server: the leaf must be self-signed, and its node
			// id is printed for the owner to compare before approving.
			c, err := pairClient(to, keys, pinned)
			if err != nil {
				return err
			}
			clientInfo := map[string]string{}
			if name != "" {
				clientInfo["name"] = name
			}
			err = c.Call(cmd.Context(), "reeve.pair.request", map[string]any{
				"nodeId":        keys.nodeID,
				"signingKey":    base64.StdEncoding.EncodeToString(keys.sign.Public().(ed25519.PublicKey)),
				"encryptionKey": base64.StdEncoding.EncodeToString(keys.encPub),
				"surfaces":      surfs,
				"clientInfo":    clientInfo,
			}, nil)
			var we *wire.Error
			if !errors.As(err, &we) || we.Code != wire.CodePrincipalUnknown || !we.Data.Pending || we.Data.PairingID == "" {
				return fmt.Errorf("the target did not record the request: %w", err)
			}
			id := we.Data.PairingID
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "pairing request %s pending on %s (this node %s)\n", id, to, keys.nodeID)
			fmt.Fprint(out, serverCheck(cmd.Context(), c, to, pinned))
			// The target's data root is the target's; this machine's
			// --home does not belong on a command run over there.
			fmt.Fprintf(out, "on the target, run:\n\n  %s\n\n", approveCommand(id, surfs, ""))
			if noWait {
				fmt.Fprintf(out, "collect the token later: reeve pair poll --to %s --pairing %s%s\n", to, id, homeFlag(home))
				return nil
			}
			return awaitPairing(cmd, c, keys, root, to, id)
		},
	}
	f := cmd.Flags()
	f.StringVar(&to, "to", "", "the target's http(s) URL, or the name or node id of a node this daemon found (reeve list)")
	f.StringSliceVar(&surfaces, "surface", []string{"exec"}, "surfaces to ask for (exec, delegate, transfer)")
	f.StringVar(&home, "home", "", "data root for the node key and the credential (default $REEVE_HOME or ~/reeve)")
	f.StringVar(&name, "name", "", "what the target's owner sees as this machine's name (clientInfo.name)")
	f.BoolVar(&noWait, "no-wait", false, "print the request and return; collect it later with `reeve pair poll`")
	f.StringVar(&pinned, "pinned-node", "", "for an https target: the node id (ed19:...) its certificate must derive; without it the server is met for the first time and its node id is printed to compare")
	_ = cmd.MarkFlagRequired("to")
	return cmd
}

// resolveTo turns a --to that is not a URL (a node's name or node id) into
// the address the daemon here cached it under (reeve.fleet.resolve, over the
// control endpoint), and pins an https target to the node id the card
// carried: a record the daemon fetched over TLS pinned to that id, so the
// pairing client meets the same node. A URL passes through untouched.
func resolveTo(cmd *cobra.Command, home, to, pinned string) (string, string, error) {
	if strings.Contains(to, "://") {
		return to, pinned, nil
	}
	c, root, err := clientFor("", home)
	if err != nil {
		return "", "", explain(err, root)
	}
	var r struct {
		Addr   string `json:"addr"`
		NodeID string `json:"nodeId"`
		Name   string `json:"name"`
		Stale  bool   `json:"stale"`
	}
	if err := c.Call(cmd.Context(), "reeve.fleet.resolve", map[string]any{"target": to}, &r); err != nil {
		var we *wire.Error
		if errors.As(err, &we) && we.Data != nil {
			switch we.Data.Reason {
			case "not_found":
				return "", "", fmt.Errorf("--to %q is not a URL, and the daemon here knows no node by that name; `reeve list` shows the nodes it found", to)
			case "ambiguous":
				return "", "", fmt.Errorf("--to %q names more than one node here (%s); name the node id, `reeve list` shows them", to, we.Message)
			}
		}
		return "", "", explain(err, root)
	}
	if r.Stale {
		fmt.Fprintf(cmd.ErrOrStderr(), "note: %s was last seen a while ago (stale); the request may not be answered\n", r.Name)
	}
	if pinned == "" && strings.HasPrefix(r.Addr, "https://") {
		pinned = r.NodeID
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "--to %s: %s at %s\n", to, r.Name, r.Addr)
	return r.Addr, pinned, nil
}

// pairClient is the client for a pair request or poll: signed with the
// node key, no token. Over https the server is verified by its node id
// with --pinned-node, or met for the first time: the leaf must then be
// self-signed, which proves continuity of the connection only, so the node
// id it presents is printed for the owner to compare with `reeve hello`
// on that machine before approving. Over http (a trusted network) nothing
// verifies the server, which the printed check says.
func pairClient(to string, keys pairKeys, pinned string) (*rpcclient.Client, error) {
	creds := rpcclient.Credentials{Key: keys.sign}
	if strings.HasPrefix(to, "https://") {
		if pinned != "" {
			creds.NodeID = pinned
		} else {
			creds.InsecureFirstContact = true
		}
	} else if pinned != "" {
		return nil, errors.New("--pinned-node needs an https target")
	}
	return rpcclient.New(to, creds)
}

// serverCheck is the line that says what the target presented and how far
// that was verified: the card carries the node id and the name.
func serverCheck(ctx context.Context, c *rpcclient.Client, to, pinned string) string {
	var card wire.Card
	if err := c.Get(ctx, "/v1/card", &card); err != nil || card.NodeID == "" {
		return "the target did not present a card, so its node id is unknown; run `reeve hello` on that machine and compare before approving\n"
	}
	named := fmt.Sprintf("the target presented node %s (%s)", card.NodeID, card.Name)
	switch {
	case !strings.HasPrefix(to, "https://"):
		return named + "; the connection is plaintext, nothing verified it\n"
	case pinned != "":
		return named + "; its certificate derives the pinned node id\n"
	default:
		return named + " over a self-signed certificate that is not verified yet: compare the node id with `reeve hello` on that machine before approving\n"
	}
}

// dataRoot is the --home flag, else the default data root.
func dataRoot(home string) (string, error) {
	if home != "" {
		return home, nil
	}
	return configHome()
}

// awaitPairing polls until the owner decides, then stores the credential.
// A canceled context (Ctrl-C) leaves the request pending on the target.
func awaitPairing(cmd *cobra.Command, c *rpcclient.Client, keys pairKeys, root, to, id string) error {
	out := cmd.OutOrStdout()
	fmt.Fprintln(out, "waiting for the owner to decide (Ctrl-C leaves the request pending)...")
	for {
		var r pairPollResult
		err := c.Call(cmd.Context(), "reeve.pair.poll", map[string]any{"pairingId": id}, &r)
		var we *wire.Error
		switch {
		case err == nil:
			return storeDelivered(cmd, c, keys, root, to, r)
		case errors.As(err, &we) && we.Data.Denied:
			return fmt.Errorf("the owner denied pairing request %s", id)
		case errors.As(err, &we) && we.Data.Pending:
			select {
			case <-cmd.Context().Done():
				return fmt.Errorf("interrupted; request %s stays pending on %s, collect it with: reeve pair poll --to %s --pairing %s%s", id, to, to, id, homeFlag(root))
			case <-time.After(pollInterval):
			}
		case errors.As(err, &we) && we.Code == wire.CodePrincipalUnknown:
			return fmt.Errorf("pairing request %s is no longer pending on %s (it expired or the daemon restarted); request again", id, to)
		default:
			return explain(err, "")
		}
	}
}

// storeDelivered opens the seal with the local enc key and writes the
// credential under identity/pairings.json, keyed by the server's node id.
func storeDelivered(cmd *cobra.Command, c *rpcclient.Client, keys pairKeys, root, to string, r pairPollResult) error {
	blob, err := base64.RawURLEncoding.DecodeString(r.Token)
	if err != nil {
		return fmt.Errorf("the sealed token is not base64url: %w", err)
	}
	token, err := pairing.Open(keys.enc, blob)
	if err != nil {
		return fmt.Errorf("the sealed token does not open with this machine's enc key: %w", err)
	}
	// The server's node id and name come from its card. The GET is signed
	// but carries no token, so the stranger's trimmed card is what comes
	// back, and that has both.
	var card wire.Card
	if err := c.Get(cmd.Context(), "/v1/card", &card); err != nil {
		return err
	}
	if card.NodeID == "" {
		return errors.New("the target's card names no node id")
	}
	pairings, err := identity.ReadPairings(root)
	if err != nil {
		return err
	}
	// Keyed by the server's node id, which is also what the client pins
	// the server's certificate to from now on (rpcclient.Credentials.NodeID).
	pairings[card.NodeID] = identity.Pairing{URL: to, Token: string(token), Name: card.Name, Surfaces: r.Surfaces, PairedAt: time.Now().UTC()}
	if err := identity.WritePairings(root, pairings); err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "paired with %s (%s)  surfaces: %s\n", card.Name, card.NodeID, strings.Join(r.Surfaces, ", "))
	fmt.Fprintf(out, "credential stored in %s\n", identity.PairingsPath(root))
	return nil
}

// `reeve pair poll --to <url> --pairing <id>` collects a decision made
// after the request: the token once approved, the refusal once denied.
func newPairPollCmd() *cobra.Command {
	var home, to, pairingID, pinned string
	cmd := &cobra.Command{
		Use:   "poll --to <url> --pairing <id>",
		Short: "Collect a pairing token for a request made earlier",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if to == "" || pairingID == "" {
				return errors.New("give --to, the target's URL, and --pairing, the pairing id")
			}
			root, err := dataRoot(home)
			if err != nil {
				return err
			}
			to, pinned, err = resolveTo(cmd, home, to, pinned)
			if err != nil {
				return err
			}
			keys, err := loadPairKeys(root)
			if err != nil {
				return err
			}
			c, err := pairClient(to, keys, pinned)
			if err != nil {
				return err
			}
			var r pairPollResult
			err = c.Call(cmd.Context(), "reeve.pair.poll", map[string]any{"pairingId": pairingID}, &r)
			var we *wire.Error
			switch {
			case err == nil:
				return storeDelivered(cmd, c, keys, root, to, r)
			case errors.As(err, &we) && we.Data.Denied:
				return fmt.Errorf("the owner denied pairing request %s", pairingID)
			case errors.As(err, &we) && we.Data.Pending:
				fmt.Fprintf(cmd.OutOrStdout(), "pairing request %s is still pending on %s\n", pairingID, to)
				return nil
			}
			return explain(err, "")
		},
	}
	f := cmd.Flags()
	f.StringVar(&to, "to", "", "the target's http(s) URL, or the name or node id of a node this daemon found (reeve list)")
	f.StringVar(&pairingID, "pairing", "", "the pairing id `reeve pair request` printed")
	f.StringVar(&home, "home", "", "data root for the node key and the credential (default $REEVE_HOME or ~/reeve)")
	f.StringVar(&pinned, "pinned-node", "", "for an https target: the node id (ed19:...) its certificate must derive")
	_ = cmd.MarkFlagRequired("to")
	_ = cmd.MarkFlagRequired("pairing")
	return cmd
}

// parseSurfaces reads --surface exec,transfer and refuses what is not one.
func parseSurfaces(flag []string) ([]string, error) {
	var out []string
	for _, item := range flag {
		for _, s := range strings.Split(item, ",") {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			if !pairing.ValidSurface(s) {
				return nil, fmt.Errorf("--surface: %q is not a surface (exec, delegate, transfer)", s)
			}
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("--surface: name at least one of exec, delegate, transfer")
	}
	return out, nil
}

// approveCommand is the exact command the owner runs on the target.
func approveCommand(id string, surfaces []string, home string) string {
	return fmt.Sprintf("reeve pending approve %s --surface %s%s", id, strings.Join(surfaces, ","), homeFlag(home))
}

// homeFlag is " --home <home>" when a data root was given explicitly.
func homeFlag(home string) string {
	if home == "" {
		return ""
	}
	return " --home " + home
}
