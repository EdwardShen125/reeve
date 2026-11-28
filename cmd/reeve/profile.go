package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v3"

	"github.com/EdwardShen125/reeve/internal/fleet"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

func init() {
	extraCommands = append(extraCommands, newProfileCmd)
}

// `reeve profile` is the CLI's view of the profiles a node keeps
// (PROTOCOL section 8.6): list them, upsert one from a file. --target is
// a node name or node id the daemon resolves in its fleet; empty is this
// machine. A profile names secrets and never carries a value: a file
// with a literal under a secret-looking key is refused before it is sent,
// with the same rule as the proxy, and nothing here prints a value.
func newProfileCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "profile",
		Short: "List and upsert the agent profiles a node runs its agents with",
		Args:  cobra.NoArgs,
	}
	cmd.AddCommand(newProfileListCmd(), newProfileSetCmd())
	return cmd
}

// `reeve profile list` prints one line per profile: its name, a * when
// it is the default, its origin (reeve.yaml or set), and per section the
// model and the host of a custom endpoint, the vendor's defaults left
// out. Secrets are not listed: a profile only names them.
func newProfileListCmd() *cobra.Command {
	var home, target string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the profiles of a node, the default marked with *",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, root, err := clientFor("", home)
			if err != nil {
				return err
			}
			profiles, err := c.ProfileList(cmd.Context(), target)
			if err != nil {
				return explain(err, root)
			}
			w := cmd.OutOrStdout()
			for _, p := range profiles {
				fmt.Fprintln(w, profileLine(p))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", "", "data root whose daemon to ask (default $REEVE_HOME or ~/reeve)")
	cmd.Flags().StringVar(&target, "target", "", "node name or node id to list the profiles of (default: this machine)")
	return cmd
}

// profileLine is one profile as a line: the name (a * when it is the
// default), the origin, and each section as agent, model and endpoint
// host, with the vendor's defaults shown as such. Peer strings are
// sanitized: a name comes from another machine.
func profileLine(p rpcclient.ProfileEntry) string {
	mark := " "
	if p.Default {
		mark = "*"
	}
	var sections []string
	if p.Codex != nil {
		host := ""
		if p.Codex.Provider != nil {
			host = p.Codex.Provider.BaseURL
		}
		sections = append(sections, sectionLine("codex", p.Codex.Model, host))
	}
	if p.Claude != nil {
		sections = append(sections, sectionLine("claude", p.Claude.Model, p.Claude.Env["ANTHROPIC_BASE_URL"]))
	}
	if len(sections) == 0 {
		sections = []string{"no sections"}
	}
	return fmt.Sprintf("%s %-20s %-5s %s", mark, fleet.Sanitize(p.Name), fleet.Sanitize(p.Origin), strings.Join(sections, "  "))
}

// sectionLine is one section: agent, model (the vendor's default when
// the profile names none) and the host of a custom endpoint.
func sectionLine(agent, model, base string) string {
	if model == "" {
		model = "(vendor default model)"
	}
	if u, err := url.Parse(base); err == nil && u.Host != "" {
		model += " @ " + fleet.Sanitize(u.Host)
	}
	return agent + " " + model
}

// `reeve profile set NAME FILE` upserts a profile from a JSON or YAML
// object holding the sections (codex, claude), and prints the card's
// line for each agent the profile covers.
func newProfileSetCmd() *cobra.Command {
	var home, target string
	cmd := &cobra.Command{
		Use:   "set <name> <file>",
		Short: "Upsert a profile on a node from a JSON or YAML file holding its sections",
		Long: "Upsert a profile on a node from a JSON or YAML file holding its sections (codex, claude).\n" +
			"A profile names secrets (env_key, a *_FROM key) and never carries a value: a file with a\n" +
			"literal under a secret-looking key is refused before anything is sent. Set the value with\n" +
			"`reeve secret set` on the target.",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, file := args[0], args[1]
			if name == "" {
				return errors.New("give the profile's name")
			}
			spec, err := readSpecFile(file)
			if err != nil {
				return err
			}
			// The same rule as the proxy, before anything is sent: the
			// file's text would otherwise reach the daemon's audit row.
			if err := mcpface.CheckProfileSpec(spec); err != nil {
				return err
			}
			c, root, err := clientFor("", home)
			if err != nil {
				return err
			}
			card, err := c.ProfileSet(cmd.Context(), target, name, spec)
			if err != nil {
				return explain(err, root)
			}
			w := cmd.OutOrStdout()
			fmt.Fprintf(w, "profile %s set\n", fleet.Sanitize(name))
			printCoveredAgents(w, *card, spec)
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", "", "data root whose daemon to ask (default $REEVE_HOME or ~/reeve)")
	cmd.Flags().StringVar(&target, "target", "", "node name or node id to set the profile on (default: this machine)")
	return cmd
}

// readSpecFile reads a profile's sections: YAML for .yaml and .yml, JSON
// for anything else, either way one object, answered as the JSON the
// RPC carries. An error never quotes the file: it may hold a secret.
func readSpecFile(file string) (json.RawMessage, error) {
	// #nosec G304 -- the path is the user's own file, named on the command line.
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", file, err)
	}
	var spec json.RawMessage
	switch strings.ToLower(filepath.Ext(file)) {
	case ".yaml", ".yml":
		var m map[string]any
		if err := yaml.Unmarshal(raw, &m); err != nil {
			return nil, fmt.Errorf("%s: not a YAML object: %w", file, err)
		}
		if b, err := json.Marshal(m); err != nil {
			return nil, fmt.Errorf("%s: not a YAML object with string keys", file)
		} else {
			spec = b
		}
	default:
		spec = json.RawMessage(raw)
	}
	if !json.Valid(spec) {
		return nil, fmt.Errorf("%s: not a JSON object", file)
	}
	return spec, nil
}

// printCoveredAgents prints, for each section the spec names, the card's
// line for that agent: the profile it runs with now, its model and its
// endpoint, or that the node does not list the agent.
func printCoveredAgents(w io.Writer, card wire.Card, spec json.RawMessage) {
	var sections map[string]json.RawMessage
	if err := json.Unmarshal(spec, &sections); err != nil {
		return
	}
	for _, agent := range slices.Sorted(maps.Keys(sections)) {
		var found *wire.AgentInfo
		for i := range card.Agents {
			if card.Agents[i].Name == agent {
				found = &card.Agents[i]
			}
		}
		if found == nil {
			fmt.Fprintf(w, "  %s  not on the card of %s\n", fleet.Sanitize(agent), fleet.Sanitize(card.Name))
			continue
		}
		model, endpoint := found.Model, found.Endpoint
		if model == "" {
			model = "vendor default"
		}
		if endpoint == "" {
			endpoint = "vendor default"
		}
		fmt.Fprintf(w, "  %s  profile %s  model %s  endpoint %s\n", fleet.Sanitize(found.Name), fleet.Sanitize(found.Profile), fleet.Sanitize(model), fleet.Sanitize(endpoint))
	}
}
